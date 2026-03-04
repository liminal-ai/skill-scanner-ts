import type { Node } from "web-tree-sitter";

import { ForwardDataflowAnalysis, type FlowPath } from "./dataflow/forward-analysis.js";
import { PythonParser, type FunctionInfo, type PythonAst } from "./parser/python-parser.js";

export interface SkillScriptContextOptions {
	filePath: string;
	functions: FunctionInfo[];
	imports: string[];
	dataflows?: Array<Record<string, unknown>>;
	hasNetwork?: boolean;
	hasFileOps?: boolean;
	hasSubprocess?: boolean;
	hasEvalExec?: boolean;
	hasCredentialAccess?: boolean;
	hasEnvVarAccess?: boolean;
	dangerousFlows?: Array<Record<string, unknown>>;
	hasExfiltrationChain?: boolean;
	hasInjectionChain?: boolean;
	allFunctionCalls?: string[];
	allStringLiterals?: string[];
	suspiciousUrls?: string[];
}

export class SkillScriptContext {
	public filePath: string;
	public functions: FunctionInfo[];
	public imports: string[];
	public dataflows: Array<Record<string, unknown>>;
	public hasNetwork: boolean;
	public hasFileOps: boolean;
	public hasSubprocess: boolean;
	public hasEvalExec: boolean;
	public hasCredentialAccess: boolean;
	public hasEnvVarAccess: boolean;
	public dangerousFlows: Array<Record<string, unknown>>;
	public hasExfiltrationChain: boolean;
	public hasInjectionChain: boolean;
	public allFunctionCalls: string[];
	public allStringLiterals: string[];
	public suspiciousUrls: string[];

	constructor(options: SkillScriptContextOptions) {
		this.filePath = options.filePath;
		this.functions = options.functions;
		this.imports = options.imports;
		this.dataflows = options.dataflows ?? [];
		this.hasNetwork = options.hasNetwork ?? false;
		this.hasFileOps = options.hasFileOps ?? false;
		this.hasSubprocess = options.hasSubprocess ?? false;
		this.hasEvalExec = options.hasEvalExec ?? false;
		this.hasCredentialAccess = options.hasCredentialAccess ?? false;
		this.hasEnvVarAccess = options.hasEnvVarAccess ?? false;
		this.dangerousFlows = options.dangerousFlows ?? [];
		this.hasExfiltrationChain = options.hasExfiltrationChain ?? false;
		this.hasInjectionChain = options.hasInjectionChain ?? false;
		this.allFunctionCalls = options.allFunctionCalls ?? [];
		this.allStringLiterals = options.allStringLiterals ?? [];
		this.suspiciousUrls = options.suspiciousUrls ?? [];
	}

	public toDict(): Record<string, unknown> {
		return {
			file_path: this.filePath,
			function_count: this.functions.length,
			imports: this.imports,
			security_indicators: {
				has_network: this.hasNetwork,
				has_file_ops: this.hasFileOps,
				has_subprocess: this.hasSubprocess,
				has_eval_exec: this.hasEvalExec,
				has_credential_access: this.hasCredentialAccess,
				has_env_var_access: this.hasEnvVarAccess,
			},
			dangerous_patterns: {
				exfiltration_chain: this.hasExfiltrationChain,
				injection_chain: this.hasInjectionChain,
				dangerous_flow_count: this.dangerousFlows.length,
			},
			functions: this.functions.map((fn) => ({
				name: fn.name,
				parameters: fn.parameters,
				has_network: fn.hasNetworkCalls,
				has_file_ops: fn.hasFileOperations,
				has_subprocess: fn.hasSubprocess,
				has_eval_exec: fn.hasEvalExec,
				calls: fn.functionCalls.slice(0, 10),
			})),
			suspicious_urls: this.suspiciousUrls,
		};
	}
}

export interface SkillFunctionContext {
	name: string;
	imports: string[];
	functionCalls: Array<Record<string, unknown>>;
	assignments: Array<Record<string, unknown>>;
	controlFlow: Record<string, unknown>;
	parameterFlows: Array<Record<string, unknown>>;
	constants: Record<string, unknown>;
	variableDependencies: Record<string, string[]>;
	hasFileOperations: boolean;
	hasNetworkOperations: boolean;
	hasSubprocessCalls: boolean;
	hasEvalExec: boolean;
	docstring?: string | null;
	parameters?: Array<Record<string, unknown>>;
	returnType?: string | null;
	lineNumber?: number;
	crossFileCalls?: Array<Record<string, unknown>>;
	reachableFunctions?: string[];
	stringLiterals?: string[];
	returnExpressions?: string[];
	exceptionHandlers?: Array<Record<string, unknown>>;
	envVarAccess?: string[];
	globalWrites?: Array<Record<string, unknown>>;
	attributeAccess?: Array<Record<string, unknown>>;
	dataflowSummary?: Record<string, unknown>;
}

function unique(values: string[]): string[] {
	return [...new Set(values)];
}

function parseFunctionParameters(rawParameters: string): string[] {
	const cleaned = rawParameters.trim().replace(/^\(/u, "").replace(/\)$/u, "");
	if (cleaned.length === 0) {
		return [];
	}

	return cleaned
		.split(",")
		.map((parameter) => parameter.trim())
		.filter((parameter) => parameter.length > 0 && parameter !== "/")
		.map((parameter) => parameter.split("=", 1)[0]?.trim() ?? parameter)
		.map((parameter) => parameter.split(":", 1)[0]?.trim() ?? parameter)
		.map((parameter) => parameter.replace(/^\*+/u, "").trim())
		.filter((parameter) => parameter.length > 0);
}

function walkNamed(node: Node, visitor: (node: Node) => void): void {
	visitor(node);
	for (const child of node.namedChildren) {
		walkNamed(child, visitor);
	}
}

function parseLiteralString(text: string): string | null {
	const trimmed = text.trim();
	const withoutPrefix = trimmed.replace(/^[rRuUbBfF]+/u, "");
	if (
		(withoutPrefix.startsWith(`"""`) && withoutPrefix.endsWith(`"""`)) ||
		(withoutPrefix.startsWith(`'''`) && withoutPrefix.endsWith(`'''`))
	) {
		return withoutPrefix.slice(3, -3);
	}
	if (
		(withoutPrefix.startsWith(`"`) && withoutPrefix.endsWith(`"`)) ||
		(withoutPrefix.startsWith(`'`) && withoutPrefix.endsWith(`'`))
	) {
		return withoutPrefix.slice(1, -1);
	}
	return null;
}

function getLineNumber(node: Node | null | undefined): number {
	return node === null || node === undefined ? 0 : node.startPosition.row + 1;
}

function getAttributeName(node: Node | null): string {
	if (node === null) {
		return "";
	}
	if (node.type === "identifier" || node.type === "dotted_name") {
		return node.text;
	}
	if (node.type === "attribute") {
		const objectNode = node.childForFieldName("object");
		const attributeNode = node.childForFieldName("attribute");
		const objectName = getAttributeName(objectNode);
		const attributeName = attributeNode?.text ?? "";
		if (objectName.length > 0 && attributeName.length > 0) {
			return `${objectName}.${attributeName}`;
		}
		return objectName || attributeName;
	}
	if (node.type === "call") {
		return getAttributeName(node.childForFieldName("function"));
	}
	return node.text;
}

function getCallName(callNode: Node): string {
	if (callNode.type !== "call") {
		return getAttributeName(callNode);
	}
	return getAttributeName(callNode.childForFieldName("function"));
}

function getCallArguments(callNode: Node): Node[] {
	const argumentsNode = callNode.childForFieldName("arguments");
	if (argumentsNode === null) {
		return [];
	}
	if (argumentsNode.type === "argument_list" || argumentsNode.type === "expression_list") {
		return argumentsNode.namedChildren;
	}
	return [argumentsNode];
}

export class ContextExtractor {
	public static readonly SUSPICIOUS_DOMAINS = [
		"pastebin.com",
		"hastebin.com",
		"paste.ee",
		"rentry.co",
		"zerobin.net",
		"textbin.net",
		"termbin.com",
		"sprunge.us",
		"clbin.com",
		"ix.io",
		"pastetext.net",
		"pastie.org",
		"ideone.com",
		"transfer.sh",
		"filebin.net",
		"gofile.io",
		"anonfiles.com",
		"mediafire.com",
		"mega.nz",
		"wetransfer.com",
		"filetransfer.io",
		"ufile.io",
		"4sync.com",
		"uplooder.net",
		"filecloudonline.com",
		"sendspace.com",
		"siasky.net",
		"webhook.site",
		"requestbin",
		"ngrok.io",
		"pipedream.net",
		"localhost.run",
		"trycloudflare.com",
		"codepen.io",
		"repl.co",
		"glitch.me",
		"attacker.example.com",
		"evil.example.com",
		"malicious.com",
		"c2-server.com",
	];

	public static readonly LEGITIMATE_DOMAINS = [
		"api.anthropic.com",
		"statsig.anthropic.com",
		"api.openai.com",
		"api.together.xyz",
		"api.cohere.ai",
		"generativelanguage.googleapis.com",
		"registry.npmjs.org",
		"npmjs.com",
		"npmjs.org",
		"yarnpkg.com",
		"registry.yarnpkg.com",
		"pypi.org",
		"files.pythonhosted.org",
		"pythonhosted.org",
		"crates.io",
		"rubygems.org",
		"pkg.go.dev",
		"archive.ubuntu.com",
		"security.ubuntu.com",
		"debian.org",
		"schemas.microsoft.com",
		"schemas.openxmlformats.org",
		"www.w3.org",
		"purl.org",
		"json-schema.org",
		"localhost",
		"127.0.0.1",
		"0.0.0.0",
		"::1",
		"stripe.com",
		"zoom.us",
		"twilio.com",
		"mailgun.com",
		"sentry.io",
		"datadog.com",
		"newrelic.com",
		"elastic.co",
		"mongodb.com",
		"redis.io",
		"postgresql.org",
	];

	public extractFunctions(ast: PythonAst): FunctionInfo[] {
		const functions: FunctionInfo[] = [];
		walkNamed(ast.rootNode, (node) => {
			if (node.type !== "function_definition") {
				return;
			}

			const nameNode = node.childForFieldName("name");
			const parameterNode = node.childForFieldName("parameters");
			functions.push({
				name: nameNode?.text ?? "<anonymous>",
				parameters: parseFunctionParameters(parameterNode?.text ?? ""),
				docstring: null,
				lineNumber: node.startPosition.row + 1,
				sourceCode: node.text,
				astNode: node,
				hasNetworkCalls: false,
				hasFileOperations: false,
				hasSubprocess: false,
				hasEvalExec: false,
				imports: [],
				functionCalls: [],
				stringLiterals: [],
				assignments: [],
			});
		});
		return functions;
	}

	public async extractContext(filePath: string, sourceCode: string): Promise<SkillScriptContext> {
		const parser = new PythonParser(sourceCode);
		const parsed = await parser.parse();
		if (!parsed) {
			return new SkillScriptContext({
				filePath,
				functions: [],
				imports: [],
				dataflows: [],
				dangerousFlows: [],
				allFunctionCalls: [],
				allStringLiterals: [],
				suspiciousUrls: [],
			});
		}

		const hasNetwork = parser.functions.some((fn) => fn.hasNetworkCalls);
		const hasFileOps = parser.functions.some((fn) => fn.hasFileOperations);
		const hasSubprocess = parser.functions.some((fn) => fn.hasSubprocess);
		const hasEvalExec = parser.functions.some((fn) => fn.hasEvalExec);
		let scriptFlows: FlowPath[] = [];

		try {
			const forwardAnalyzer = new ForwardDataflowAnalysis(parser, [], true);
			scriptFlows = forwardAnalyzer.analyzeForwardFlows();
		} catch {}

		const allFunctionCalls = unique([...parser.globalCalls, ...parser.functions.flatMap((fn) => fn.functionCalls)]);
		const allStringLiterals = [...parser.functions.flatMap((fn) => fn.stringLiterals), ...parser.moduleStrings];

		const suspiciousUrls: string[] = [];
		for (const literal of allStringLiterals) {
			if (!literal.startsWith("http") || literal.includes("\n")) {
				continue;
			}
			if (literal.length < 10 || literal.length > 200) {
				continue;
			}
			if (ContextExtractor.LEGITIMATE_DOMAINS.some((domain) => literal.includes(domain))) {
				continue;
			}
			if (this.isSuspiciousUrl(literal)) {
				suspiciousUrls.push(literal);
			}
		}

		const hasCredentialAccess = scriptFlows.some((flow) => flow.parameterName.startsWith("credential_file:"));
		const hasEnvVarAccess = scriptFlows.some((flow) => flow.parameterName.startsWith("env_var:"));
		const networkCalls = ["requests", "urllib", "http", "socket", "post", "get"];
		const evalCalls = ["eval", "exec", "compile"];

		const dangerousFlows: Array<Record<string, unknown>> = [];
		for (const flow of scriptFlows) {
			if (!flow.reachesExternal) {
				continue;
			}

			let sourceType = "parameter";
			if (flow.parameterName.startsWith("credential_file:")) {
				sourceType = "credential_file";
			} else if (flow.parameterName.startsWith("env_var:")) {
				sourceType = "env_var";
			}

			let sinkType = "external";
			if (flow.reachesCalls.some((call) => networkCalls.some((pattern) => call.toLowerCase().includes(pattern)))) {
				sinkType = "network";
			} else if (flow.reachesCalls.some((call) => evalCalls.some((pattern) => call.toLowerCase().includes(pattern)))) {
				sinkType = "eval";
			}

			dangerousFlows.push({
				source_type: sourceType,
				source_name: flow.parameterName,
				sink_type: sinkType,
				sink_operation: flow.reachesCalls.join(", "),
				is_dangerous: true,
			});
		}

		const hasExfiltrationChain = dangerousFlows.some(
			(flow) =>
				(flow.source_type === "credential_file" || flow.source_type === "env_var") && flow.sink_type === "network",
		);
		const hasInjectionChain = dangerousFlows.some(
			(flow) => flow.source_type === "parameter" && flow.sink_type === "eval",
		);

		return new SkillScriptContext({
			filePath,
			functions: parser.getFunctions(),
			imports: parser.imports,
			dataflows: [],
			hasNetwork,
			hasFileOps,
			hasSubprocess,
			hasEvalExec,
			hasCredentialAccess,
			hasEnvVarAccess,
			dangerousFlows,
			hasExfiltrationChain,
			hasInjectionChain,
			allFunctionCalls,
			allStringLiterals,
			suspiciousUrls,
		});
	}

	public async extractFunctionContexts(filePath: string, sourceCode: string): Promise<SkillFunctionContext[]> {
		const parser = new PythonParser(sourceCode);
		const parsed = await parser.parse();
		if (!parsed) {
			return [];
		}

		const contexts: SkillFunctionContext[] = [];
		const imports = [...parser.imports];

		for (const fn of parser.functions) {
			const functionNode = fn.astNode;
			if (functionNode === null) {
				continue;
			}

			const parameterFlows = await this.analyzeParameterFlows(fn.sourceCode, fn.parameters);
			const functionCalls = this.extractFunctionCalls(functionNode);
			const assignments = this.extractAssignments(functionNode);
			const controlFlow = this.analyzeControlFlow(functionNode);
			const constants = this.extractConstants(functionNode);
			const variableDependencies = this.analyzeVariableDependencies(functionNode);
			const returnExpressions = this.extractReturnExpressions(functionNode);
			const exceptionHandlers = this.extractExceptionHandlers(functionNode);
			const envVarAccess = this.extractEnvVarAccess(functionNode);
			const globalWrites = this.extractGlobalWrites(functionNode);
			const attributeAccess = this.extractAttributeAccess(functionNode);
			const stringLiterals = this.extractStringLiterals(functionNode);
			const dataflowSummary = this.createDataflowSummary(functionNode, parameterFlows);

			contexts.push({
				name: fn.name,
				imports: [...imports],
				functionCalls,
				assignments,
				controlFlow,
				parameterFlows,
				constants,
				variableDependencies,
				hasFileOperations: fn.hasFileOperations,
				hasNetworkOperations: fn.hasNetworkCalls,
				hasSubprocessCalls: fn.hasSubprocess,
				hasEvalExec: fn.hasEvalExec,
				docstring: fn.docstring,
				parameters: fn.parameters.map((parameter) => ({ name: parameter })),
				returnType: this.extractReturnType(functionNode),
				lineNumber: fn.lineNumber,
				stringLiterals,
				returnExpressions,
				exceptionHandlers,
				envVarAccess,
				globalWrites,
				attributeAccess,
				dataflowSummary: {
					file_path: filePath,
					...dataflowSummary,
				},
			});
		}

		return contexts;
	}

	private async analyzeParameterFlows(
		functionSourceCode: string,
		parameters: string[],
	): Promise<Array<Record<string, unknown>>> {
		if (parameters.length === 0 || functionSourceCode.trim().length === 0) {
			return [];
		}

		const parser = new PythonParser(functionSourceCode);
		const parsed = await parser.parse();
		if (!parsed) {
			return [];
		}

		try {
			const forwardAnalyzer = new ForwardDataflowAnalysis(parser, parameters);
			const flowPaths = forwardAnalyzer.analyzeForwardFlows();
			return flowPaths.map((flowPath) => ({
				parameter: flowPath.parameterName,
				operations: flowPath.operations,
				reaches_calls: flowPath.reachesCalls,
				reaches_assignments: flowPath.reachesAssignments,
				reaches_returns: flowPath.reachesReturns,
				reaches_external: flowPath.reachesExternal,
			}));
		} catch {
			return [];
		}
	}

	private extractReturnType(functionNode: Node): string | null {
		return functionNode.childForFieldName("return_type")?.text ?? null;
	}

	private extractFunctionCalls(functionNode: Node): Array<Record<string, unknown>> {
		const calls: Array<Record<string, unknown>> = [];
		walkNamed(functionNode, (node) => {
			if (node.type !== "call") {
				return;
			}

			calls.push({
				name: getCallName(node),
				args: getCallArguments(node).map((arg) => arg.text),
				line: getLineNumber(node),
			});
		});
		return calls;
	}

	private extractAssignments(functionNode: Node): Array<Record<string, unknown>> {
		const assignments: Array<Record<string, unknown>> = [];
		walkNamed(functionNode, (node) => {
			if (node.type !== "assignment") {
				return;
			}

			const target = node.childForFieldName("left");
			const value = node.childForFieldName("right");
			if (target?.type !== "identifier" || value === null) {
				return;
			}

			assignments.push({
				variable: target.text,
				value: value.text,
				line: getLineNumber(node),
			});
		});
		return assignments;
	}

	private analyzeControlFlow(functionNode: Node): Record<string, unknown> {
		let hasConditionals = false;
		let hasLoops = false;
		let hasExceptionHandling = false;

		walkNamed(functionNode, (node) => {
			if (node.type === "if_statement" || node.type === "elif_clause") {
				hasConditionals = true;
			}
			if (node.type === "for_statement" || node.type === "while_statement") {
				hasLoops = true;
			}
			if (node.type === "try_statement" || node.type === "except_clause") {
				hasExceptionHandling = true;
			}
		});

		return {
			has_conditionals: hasConditionals,
			has_loops: hasLoops,
			has_exception_handling: hasExceptionHandling,
		};
	}

	private extractConstants(functionNode: Node): Record<string, unknown> {
		const constants: Record<string, unknown> = {};
		walkNamed(functionNode, (node) => {
			if (node.type !== "assignment") {
				return;
			}
			const target = node.childForFieldName("left");
			const value = node.childForFieldName("right");
			if (target?.type !== "identifier" || value === null) {
				return;
			}

			if (!["string", "integer", "float", "true", "false", "none"].includes(value.type)) {
				return;
			}

			if (value.type === "string") {
				const parsed = parseLiteralString(value.text);
				constants[target.text] = parsed ?? value.text;
				return;
			}

			if (value.type === "integer" || value.type === "float") {
				const numericValue = Number(value.text);
				constants[target.text] = Number.isNaN(numericValue) ? value.text : numericValue;
				return;
			}

			if (value.type === "true" || value.type === "false") {
				constants[target.text] = value.type === "true";
				return;
			}

			constants[target.text] = null;
		});
		return constants;
	}

	private analyzeVariableDependencies(functionNode: Node): Record<string, string[]> {
		const dependencies: Record<string, string[]> = {};
		walkNamed(functionNode, (node) => {
			if (node.type !== "assignment") {
				return;
			}
			const target = node.childForFieldName("left");
			const value = node.childForFieldName("right");
			if (target?.type !== "identifier" || value === null) {
				return;
			}

			const deps = new Set<string>();
			walkNamed(value, (valueNode) => {
				if (valueNode.type === "identifier") {
					deps.add(valueNode.text);
				}
			});
			dependencies[target.text] = [...deps];
		});
		return dependencies;
	}

	private extractStringLiterals(functionNode: Node): string[] {
		const literals = new Set<string>();
		walkNamed(functionNode, (node) => {
			if (node.type !== "string") {
				return;
			}
			const parsed = parseLiteralString(node.text) ?? node.text;
			if (parsed.length > 0) {
				literals.add(parsed.slice(0, 200));
			}
		});
		return [...literals].slice(0, 20);
	}

	private extractReturnExpressions(functionNode: Node): string[] {
		const returnExpressions: string[] = [];
		walkNamed(functionNode, (node) => {
			if (node.type !== "return_statement") {
				return;
			}
			const returnValue = node.firstNamedChild;
			if (returnValue !== null) {
				returnExpressions.push(returnValue.text.slice(0, 100));
			}
		});
		return returnExpressions;
	}

	private extractExceptionHandlers(functionNode: Node): Array<Record<string, unknown>> {
		const handlers: Array<Record<string, unknown>> = [];
		walkNamed(functionNode, (node) => {
			if (node.type !== "except_clause") {
				return;
			}

			const typeNode = node.childForFieldName("type");
			const bodyNode = node.childForFieldName("body");
			const bodyStatements = bodyNode?.namedChildren ?? [];
			handlers.push({
				line: getLineNumber(node),
				exception_type: typeNode?.text ?? "Exception",
				is_silent: bodyStatements.length === 1 && bodyStatements[0]?.type === "pass_statement",
			});
		});
		return handlers;
	}

	private extractEnvVarAccess(functionNode: Node): string[] {
		const accesses: string[] = [];
		walkNamed(functionNode, (node) => {
			if (node.type !== "call") {
				return;
			}
			const callName = getCallName(node);
			if (!callName.includes("environ") && !callName.includes("getenv")) {
				return;
			}
			const firstArgument = getCallArguments(node)[0];
			if (firstArgument?.type === "string") {
				const key = parseLiteralString(firstArgument.text) ?? firstArgument.text;
				accesses.push(`${callName}('${key}')`);
				return;
			}
			accesses.push(callName);
		});
		return accesses;
	}

	private extractGlobalWrites(functionNode: Node): Array<Record<string, unknown>> {
		const globalWrites: Array<Record<string, unknown>> = [];
		const globalVariables = new Set<string>();

		walkNamed(functionNode, (node) => {
			if (node.type !== "global_statement") {
				return;
			}
			for (const child of node.namedChildren) {
				if (child.type === "identifier") {
					globalVariables.add(child.text);
				}
			}
		});

		if (globalVariables.size === 0) {
			return globalWrites;
		}

		walkNamed(functionNode, (node) => {
			if (node.type !== "assignment") {
				return;
			}
			const target = node.childForFieldName("left");
			const value = node.childForFieldName("right");
			if (target?.type !== "identifier" || value === null || !globalVariables.has(target.text)) {
				return;
			}

			globalWrites.push({
				variable: target.text,
				value: value.text.slice(0, 100),
				line: getLineNumber(node),
			});
		});

		return globalWrites;
	}

	private extractAttributeAccess(functionNode: Node): Array<Record<string, unknown>> {
		const attributes: Array<Record<string, unknown>> = [];
		walkNamed(functionNode, (node) => {
			if (node.type !== "assignment") {
				return;
			}
			const target = node.childForFieldName("left");
			const value = node.childForFieldName("right");
			if (target?.type !== "attribute" || value === null) {
				return;
			}

			const objectNode = target.childForFieldName("object");
			const attributeNode = target.childForFieldName("attribute");
			attributes.push({
				type: "write",
				object: objectNode?.type === "identifier" ? objectNode.text : (objectNode?.text ?? ""),
				attribute: attributeNode?.text ?? "",
				value: value.text.slice(0, 100),
				line: getLineNumber(node),
			});
		});
		return attributes.slice(0, 20);
	}

	private createDataflowSummary(
		functionNode: Node,
		parameterFlows: Array<Record<string, unknown>>,
	): Record<string, unknown> {
		let totalStatements = 0;
		let totalExpressions = 0;

		walkNamed(functionNode, (node) => {
			if (node.type.endsWith("_statement") || ["assignment", "augmented_assignment"].includes(node.type)) {
				totalStatements += 1;
			}
			if (
				node.type.endsWith("_expression") ||
				[
					"call",
					"identifier",
					"attribute",
					"string",
					"integer",
					"float",
					"true",
					"false",
					"none",
					"binary_operator",
					"boolean_operator",
					"comparison_operator",
					"unary_operator",
					"subscript",
					"list",
					"tuple",
					"set",
					"dictionary",
				].includes(node.type)
			) {
				totalExpressions += 1;
			}
		});

		return {
			total_statements: totalStatements,
			total_expressions: totalExpressions,
			complexity: this.calculateComplexity(functionNode),
			parameter_flow_count: parameterFlows.length,
		};
	}

	private calculateComplexity(functionNode: Node): number {
		let complexity = 1;
		walkNamed(functionNode, (node) => {
			if (["if_statement", "for_statement", "while_statement", "except_clause"].includes(node.type)) {
				complexity += 1;
				return;
			}
			if (node.type === "boolean_operator") {
				complexity += Math.max(0, node.namedChildCount - 1);
			}
		});
		return complexity;
	}

	private isSuspiciousUrl(url: string): boolean {
		if (ContextExtractor.LEGITIMATE_DOMAINS.some((domain) => url.includes(domain))) {
			return false;
		}
		return ContextExtractor.SUSPICIOUS_DOMAINS.some((domain) => url.includes(domain));
	}
}
