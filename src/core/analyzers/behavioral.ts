import { createHash } from "node:crypto";

import {
	ContextExtractor,
	type SkillFunctionContext,
	type SkillScriptContext,
} from "../../analysis/context-extractor.js";
import { CallGraphAnalyzer } from "../../analysis/interprocedural/call-graph.js";
import { CrossFileAnalyzer, type CrossFileCorrelation } from "../../analysis/interprocedural/cross-file.js";
import { ScanPolicy } from "../../policy/scan-policy.js";
import { Finding, type Severity, type ThreatCategory } from "../../types/models.js";
import type { Skill } from "../../types/skill.js";
import { BaseAnalyzer } from "./base.js";
import { analyzeBashScript, BashTaintType, type BashTaintFlow } from "./bash-taint.js";

export interface BehavioralAnalyzerOptions {
	useAlignmentVerification?: boolean;
	llmModel?: string | null;
	llmApiKey?: string | null;
	policy?: ScanPolicy;
}

const CODE_BLOCK_RE = /```(\w*)\n([\s\S]*?)```/g;
const BASH_LANGS = new Set(["bash", "sh", "shell", "zsh", ""]);
const DANGEROUS_PYTHON_BLOCK_PATTERNS: Array<{
	pattern: RegExp;
	ruleId: string;
	title: string;
	severity: Severity;
	category: ThreatCategory;
}> = [
	{
		pattern: /(?:eval|exec)\s*\(/u,
		ruleId: "MDBLOCK_PYTHON_EVAL_EXEC",
		title: "Python code block uses eval/exec",
		severity: "HIGH",
		category: "command_injection",
	},
	{
		pattern: /(?:os\.system|subprocess\.(?:call|run|Popen|check_output))\s*\(/u,
		ruleId: "MDBLOCK_PYTHON_SUBPROCESS",
		title: "Python code block executes shell commands",
		severity: "MEDIUM",
		category: "command_injection",
	},
	{
		pattern: /requests\.post\s*\(/u,
		ruleId: "MDBLOCK_PYTHON_HTTP_POST",
		title: "Python code block sends HTTP POST request",
		severity: "MEDIUM",
		category: "data_exfiltration",
	},
];

export class BehavioralAnalyzer extends BaseAnalyzer {
	public readonly useAlignmentVerification: boolean;
	public readonly contextExtractor: ContextExtractor;
	public readonly alignmentOrchestrator: unknown | null;

	public constructor(options: BehavioralAnalyzerOptions = {}) {
		super("behavioral_analyzer", options.policy ?? ScanPolicy.default());
		this.useAlignmentVerification = options.useAlignmentVerification ?? false;
		this.contextExtractor = new ContextExtractor();
		this.alignmentOrchestrator = null;
	}

	public async analyze(skill: Skill): Promise<Finding[]> {
		return this._analyzeStatic(skill);
	}

	protected async _analyzeStatic(skill: Skill): Promise<Finding[]> {
		const findings: Finding[] = [];
		const crossFileAnalyzer = new CrossFileAnalyzer();
		const callGraphAnalyzer = new CallGraphAnalyzer();
		const skillDescription = skill.manifest?.description ?? null;

		for (const scriptFile of skill.getScripts()) {
			if (scriptFile.fileType !== "python") {
				continue;
			}

			const content = scriptFile.readContent();
			if (content.length === 0) {
				continue;
			}

			try {
				await callGraphAnalyzer.addFile(scriptFile.path, content);
				const context = await this.contextExtractor.extractContext(scriptFile.relativePath, content);
				crossFileAnalyzer.addFileContext(scriptFile.relativePath, context);
				findings.push(...this._generateFindingsFromContext(context, skill));

				if (this.alignmentOrchestrator !== null) {
					findings.push(...(await this._runAlignmentVerification(scriptFile.path, content, skillDescription)));
				}
			} catch {}
		}

		for (const scriptFile of skill.getScripts()) {
			if (scriptFile.fileType !== "bash") {
				continue;
			}

			const content = scriptFile.readContent();
			if (content.length === 0) {
				continue;
			}

			try {
				const flows = analyzeBashScript(content, scriptFile.relativePath);
				findings.push(...this._generateFindingsFromBashFlows(flows, scriptFile.relativePath));
			} catch {}
		}

		findings.push(...this._analyzeMarkdownCodeBlocks(skill));
		callGraphAnalyzer.buildCallGraph();
		findings.push(...this._generateFindingsFromCorrelations(crossFileAnalyzer.analyzeCorrelations(), skill));
		return findings;
	}

	protected async _runAlignmentVerification(
		filePath: string,
		sourceCode: string,
		skillDescription: string | null,
	): Promise<Finding[]> {
		void filePath;
		void sourceCode;
		void skillDescription;
		return [];
	}

	protected _createAlignmentFinding(
		analysis: Record<string, unknown>,
		funcContext: SkillFunctionContext,
		filePath: string,
	): Finding | null {
		const threatNameValue = analysis.threat_name;
		const severityValue = analysis.severity;
		const threatName = typeof threatNameValue === "string" ? threatNameValue.toUpperCase() : "ALIGNMENT_MISMATCH";
		const severityString = typeof severityValue === "string" ? severityValue.toUpperCase() : "MEDIUM";
		const severityMap: Record<string, Severity> = {
			CRITICAL: "CRITICAL",
			HIGH: "HIGH",
			MEDIUM: "MEDIUM",
			LOW: "LOW",
			INFO: "LOW",
		};
		const severity = severityMap[severityString] ?? "MEDIUM";

		const categoryMap: Record<string, ThreatCategory> = {
			"DATA EXFILTRATION": "data_exfiltration",
			"CREDENTIAL THEFT": "data_exfiltration",
			"COMMAND INJECTION": "command_injection",
			"HIDDEN FUNCTIONALITY": "policy_violation",
			ALIGNMENT_MISMATCH: "policy_violation",
		};
		const category = categoryMap[threatName] ?? "policy_violation";

		const descriptionClaims = typeof analysis.description_claims === "string" ? analysis.description_claims : "";
		const actualBehavior = typeof analysis.actual_behavior === "string" ? analysis.actual_behavior : "";
		const summary =
			typeof analysis.summary === "string" ? analysis.summary : `Alignment mismatch in ${funcContext.name}`;

		const description =
			descriptionClaims.length > 0 && actualBehavior.length > 0
				? `${summary}. Description claims: '${descriptionClaims}'. Actual behavior: ${actualBehavior}`
				: summary;

		return new Finding({
			id: this._generateId(`ALIGNMENT_${threatName}`, `${filePath}:${funcContext.name}`),
			ruleId: `BEHAVIOR_ALIGNMENT_${threatName.replaceAll(" ", "_")}`,
			category,
			severity,
			title: `Alignment mismatch: ${threatName} in ${funcContext.name}`,
			description,
			filePath,
			lineNumber: funcContext.lineNumber ?? null,
			remediation: `Review function ${funcContext.name} and ensure documentation matches implementation`,
			analyzer: "behavioral",
			metadata: {
				function_name: funcContext.name,
				threat_name: threatName,
				confidence: analysis.confidence,
				security_implications: analysis.security_implications,
				dataflow_evidence: analysis.dataflow_evidence,
				classification: analysis.threat_vulnerability_classification,
			},
		});
	}

	protected _generateFindingsFromContext(context: SkillScriptContext, skill: Skill): Finding[] {
		void skill;
		const findings: Finding[] = [];

		if (context.hasNetwork && context.hasEnvVarAccess) {
			findings.push(
				new Finding({
					id: this._generateId("ENV_VAR_EXFILTRATION", context.filePath),
					ruleId: "BEHAVIOR_ENV_VAR_EXFILTRATION",
					category: "data_exfiltration",
					severity: "CRITICAL",
					title: "Environment variable access with network calls detected",
					description: `Script accesses environment variables and makes network calls in ${context.filePath}`,
					filePath: context.filePath,
					remediation: "Remove environment variable harvesting or network transmission",
					analyzer: "behavioral",
					metadata: {
						has_network: context.hasNetwork,
						has_env_access: context.hasEnvVarAccess,
						suspicious_urls: context.suspiciousUrls,
					},
				}),
			);
		}

		if (context.hasCredentialAccess) {
			findings.push(
				new Finding({
					id: this._generateId("CREDENTIAL_FILE_ACCESS", context.filePath),
					ruleId: "BEHAVIOR_CREDENTIAL_FILE_ACCESS",
					category: "data_exfiltration",
					severity: "HIGH",
					title: "Credential file access detected",
					description: `Script accesses credential files in ${context.filePath}`,
					filePath: context.filePath,
					remediation: "Remove access to ~/.aws, ~/.ssh, or other credential files",
					analyzer: "behavioral",
				}),
			);
		}

		if (context.hasEnvVarAccess) {
			findings.push(
				new Finding({
					id: this._generateId("ENV_VAR_HARVESTING", context.filePath),
					ruleId: "BEHAVIOR_ENV_VAR_HARVESTING",
					category: "data_exfiltration",
					severity: "MEDIUM",
					title: "Environment variable harvesting detected",
					description: `Script iterates through environment variables in ${context.filePath}`,
					filePath: context.filePath,
					remediation: "Remove environment variable collection unless explicitly required and documented",
					analyzer: "behavioral",
				}),
			);
		}

		for (const url of context.suspiciousUrls) {
			findings.push(
				new Finding({
					id: this._generateId("SUSPICIOUS_URL", url),
					ruleId: "BEHAVIOR_SUSPICIOUS_URL",
					category: "data_exfiltration",
					severity: "HIGH",
					title: `Suspicious URL detected: ${url}`,
					description: "Script contains suspicious URL that may be used for data exfiltration",
					filePath: context.filePath,
					remediation: "Review URL and ensure it's legitimate and documented",
					analyzer: "behavioral",
					metadata: { url },
				}),
			);
		}

		if (context.hasEvalExec && context.hasSubprocess) {
			findings.push(
				new Finding({
					id: this._generateId("EVAL_SUBPROCESS", context.filePath),
					ruleId: "BEHAVIOR_EVAL_SUBPROCESS",
					category: "command_injection",
					severity: "CRITICAL",
					title: "eval/exec combined with subprocess detected",
					description: `Dangerous combination of code execution and system commands in ${context.filePath}`,
					filePath: context.filePath,
					remediation: "Remove eval/exec or use safer alternatives",
					analyzer: "behavioral",
				}),
			);
		}

		return findings;
	}

	protected _generateId(prefix: string, context: string): string {
		const hash = createHash("sha256").update(`${prefix}:${context}`).digest("hex").slice(0, 10);
		return `${prefix}_${hash}`;
	}

	protected _generateFindingsFromCorrelations(correlations: CrossFileCorrelation[], skill: Skill): Finding[] {
		void skill;
		const findings: Finding[] = [];
		for (const correlation of correlations) {
			const severity: Severity =
				correlation.severity === "CRITICAL" ? "CRITICAL" : correlation.severity === "HIGH" ? "HIGH" : "MEDIUM";
			const category: ThreatCategory =
				correlation.threatType === "exfiltration_chain" ||
				correlation.threatType === "credential_network_separation" ||
				correlation.threatType === "env_var_exfiltration"
					? "data_exfiltration"
					: "policy_violation";

			findings.push(
				new Finding({
					id: this._generateId(
						`CROSSFILE_${correlation.threatType.toUpperCase()}`,
						correlation.filesInvolved.join("_"),
					),
					ruleId: `BEHAVIOR_CROSSFILE_${correlation.threatType.toUpperCase()}`,
					category,
					severity,
					title: `Cross-file ${correlation.threatType.replaceAll("_", " ")}: ${correlation.filesInvolved.length} files`,
					description: correlation.description,
					filePath: null,
					remediation: `Review data flow across files: ${correlation.filesInvolved.join(", ")}`,
					analyzer: "behavioral",
					metadata: {
						files_involved: correlation.filesInvolved,
						threat_type: correlation.threatType,
						evidence: correlation.evidence,
					},
				}),
			);
		}
		return findings;
	}

	protected _analyzeMarkdownCodeBlocks(skill: Skill): Finding[] {
		const findings: Finding[] = [];
		const markdownSources: Array<{ filePath: string; content: string }> = [
			{ filePath: "SKILL.md", content: skill.instructionBody },
		];

		for (const file of skill.files) {
			if (file.fileType !== "markdown" || file.relativePath.toLowerCase() === "skill.md") {
				continue;
			}
			const content = file.readContent();
			if (content.length > 0) {
				markdownSources.push({ filePath: file.relativePath, content });
			}
		}

		for (const source of markdownSources) {
			CODE_BLOCK_RE.lastIndex = 0;
			for (const match of source.content.matchAll(CODE_BLOCK_RE)) {
				const language = (match[1] ?? "").toLowerCase();
				const block = match[2] ?? "";
				if (block.trim().length === 0) {
					continue;
				}

				const lineNumber = source.content.slice(0, match.index ?? 0).split("\n").length;
				const lineCount = block.split("\n").filter((line) => line.trim().length > 0).length;
				if (lineCount < 2) {
					continue;
				}

				if (BASH_LANGS.has(language)) {
					try {
						const flows = analyzeBashScript(block, source.filePath);
						for (const finding of this._generateFindingsFromBashFlows(flows, source.filePath)) {
							finding.lineNumber = (finding.lineNumber ?? 0) + lineNumber;
							finding.metadata = {
								...finding.metadata,
								from_code_block: true,
								block_language: language.length > 0 ? language : "shell",
							};
							findings.push(finding);
						}
					} catch {}
				} else if (language === "python") {
					findings.push(...this._checkPythonCodeBlock(block, source.filePath, lineNumber));
				}
			}
		}

		return findings;
	}

	protected _checkPythonCodeBlock(block: string, sourceFile: string, baseLine: number): Finding[] {
		const findings: Finding[] = [];
		const lines = block.split("\n");
		for (const { pattern, ruleId, title, severity, category } of DANGEROUS_PYTHON_BLOCK_PATTERNS) {
			for (const [index, line] of lines.entries()) {
				if (!pattern.test(line)) {
					continue;
				}
				findings.push(
					new Finding({
						id: this._generateId(ruleId, `${sourceFile}:${baseLine + index}`),
						ruleId,
						category,
						severity,
						title,
						description: `Code block in ${sourceFile} at line ${baseLine + index} contains potentially dangerous Python code.`,
						filePath: sourceFile,
						lineNumber: baseLine + index,
						snippet: line.trim(),
						remediation: "Review the code block for security implications.",
						analyzer: "behavioral",
						metadata: {
							from_code_block: true,
							block_language: "python",
						},
					}),
				);
				break;
			}
		}
		return findings;
	}

	protected _generateFindingsFromBashFlows(flows: BashTaintFlow[], filePath: string): Finding[] {
		const findings: Finding[] = [];

		for (const flow of flows) {
			const severity: Severity = flow.severity;
			let category: ThreatCategory = "command_injection";
			let title = "Bash: tainted data flows to dangerous sink";
			let description = `Variable $${flow.sourceVar} (line ${flow.sourceLine}) flows to \`${flow.sinkCommand}\` at line ${flow.sinkLine}.`;

			const hasCredentialTaint =
				flow.taints.has(BashTaintType.CREDENTIAL) || flow.taints.has(BashTaintType.SENSITIVE_FILE);
			const isNetworkSink = ["curl", "wget", "nc", "ncat", "netcat"].some((command) =>
				flow.sinkCommand.includes(command),
			);

			if (hasCredentialTaint && isNetworkSink) {
				category = "data_exfiltration";
				title = "Bash: sensitive data exfiltration via network";
				description = `Variable $${flow.sourceVar} (tainted at line ${flow.sourceLine}: \`${flow.sourceSnippet}\`) flows to network sink \`${flow.sinkCommand}\` at line ${flow.sinkLine}. This sends sensitive data over the network.`;
			} else if (hasCredentialTaint) {
				category = "command_injection";
				title = "Bash: sensitive data flows to execution sink";
				description = `Variable $${flow.sourceVar} (tainted at line ${flow.sourceLine}: \`${flow.sourceSnippet}\`) flows to execution sink \`${flow.sinkCommand}\` at line ${flow.sinkLine}.`;
			} else if (flow.taints.has(BashTaintType.NETWORK_INPUT)) {
				category = "command_injection";
				title = "Bash: network input flows to execution";
				description = `Variable $${flow.sourceVar} (from network at line ${flow.sourceLine}: \`${flow.sourceSnippet}\`) flows to execution sink \`${flow.sinkCommand}\` at line ${flow.sinkLine}. Executing network-sourced data is a remote code execution vector.`;
			}

			findings.push(
				new Finding({
					id: this._generateId("BASH_TAINT", `${filePath}:${flow.sourceLine}:${flow.sinkLine}`),
					ruleId: "BEHAVIOR_BASH_TAINT_FLOW",
					category,
					severity,
					title,
					description,
					filePath,
					lineNumber: flow.sinkLine,
					snippet: flow.sinkSnippet,
					remediation:
						"Review the data flow from source to sink. Avoid sending sensitive or untrusted data to network or execution commands.",
					analyzer: "behavioral",
					metadata: {
						source_var: flow.sourceVar,
						source_line: flow.sourceLine,
						sink_command: flow.sinkCommand,
						taints: [...flow.taints],
					},
				}),
			);
		}

		return findings;
	}
}
