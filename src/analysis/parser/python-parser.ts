import type { Node, Tree } from "web-tree-sitter";

import { TreeSitterSetup } from "./tree-sitter-setup.js";

export interface FunctionInfo {
	name: string;
	parameters: string[];
	docstring: string | null;
	lineNumber: number;
	sourceCode: string;
	astNode: Node | null;
	hasNetworkCalls: boolean;
	hasFileOperations: boolean;
	hasSubprocess: boolean;
	hasEvalExec: boolean;
	imports: string[];
	functionCalls: string[];
	stringLiterals: string[];
	assignments: string[];
}

export interface ClassAttributeInfo {
	name: string;
	value: string;
}

export interface PythonSecurityIndicators {
	hasNetwork: boolean;
	hasFileOps: boolean;
	hasSubprocess: boolean;
	hasEvalExec: boolean;
	hasDangerousImports: boolean;
}

export type ToolName = "Read" | "Write" | "Bash" | "Grep" | "Glob" | "Network";
export type ToolInference = Record<ToolName, boolean>;

export interface PythonAst {
	tree: Tree;
	rootNode: Node;
}

function stripStringPrefix(text: string): string {
	return text.replace(/^[rRuUbBfF]+/u, "");
}

function unquotePythonString(text: string): string {
	const trimmed = text.trim();
	const withoutPrefix = stripStringPrefix(trimmed);
	if (
		(withoutPrefix.startsWith('"""') && withoutPrefix.endsWith('"""')) ||
		(withoutPrefix.startsWith("'''") && withoutPrefix.endsWith("'''"))
	) {
		return withoutPrefix.slice(3, -3);
	}
	if (
		(withoutPrefix.startsWith('"') && withoutPrefix.endsWith('"')) ||
		(withoutPrefix.startsWith("'") && withoutPrefix.endsWith("'"))
	) {
		return withoutPrefix.slice(1, -1);
	}
	return withoutPrefix;
}

function walkNamed(node: Node, visitor: (node: Node) => void): void {
	visitor(node);
	for (const child of node.namedChildren) {
		walkNamed(child, visitor);
	}
}

function parseParameters(rawParameters: string): string[] {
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

function resolveCallableName(node: Node | null): string | null {
	if (node === null) {
		return null;
	}

	switch (node.type) {
		case "identifier":
		case "dotted_name":
			return node.text;
		case "attribute": {
			const objectNode = node.childForFieldName("object");
			const attributeNode = node.childForFieldName("attribute");
			const objectName = resolveCallableName(objectNode);
			const attributeName = attributeNode?.text ?? "";
			if (objectName !== null && attributeName.length > 0) {
				return `${objectName}.${attributeName}`;
			}
			if (attributeName.length > 0) {
				return attributeName;
			}
			return objectName;
		}
		case "call":
			return resolveCallableName(node.childForFieldName("function") ?? node.firstNamedChild);
		case "subscript":
			return resolveCallableName(node.childForFieldName("value") ?? node.firstNamedChild);
		case "parenthesized_expression":
			return resolveCallableName(node.firstNamedChild);
		default:
			return null;
	}
}

function extractCallName(callNode: Node): string | null {
	if (callNode.type !== "call") {
		return null;
	}
	return resolveCallableName(callNode.childForFieldName("function") ?? callNode.firstNamedChild);
}

function collectStringValues(node: Node, minLength = 0): string[] {
	const values: string[] = [];
	walkNamed(node, (currentNode) => {
		if (currentNode.type !== "string") {
			return;
		}
		const value = unquotePythonString(currentNode.text);
		if (value.length > minLength) {
			values.push(value);
		}
	});
	return values;
}

function collectAssignedNames(node: Node): string[] {
	const names: string[] = [];
	walkNamed(node, (currentNode) => {
		if (currentNode.type === "identifier") {
			names.push(currentNode.text);
		}
	});
	return names;
}

function extractDocstring(functionNode: Node): string | null {
	const bodyNode = functionNode.childForFieldName("body");
	const firstBodyStatement = bodyNode?.firstNamedChild;
	if (firstBodyStatement?.type !== "expression_statement") {
		return null;
	}
	const firstExpression = firstBodyStatement.firstNamedChild;
	if (firstExpression?.type !== "string") {
		return null;
	}
	return unquotePythonString(firstExpression.text);
}

export class PythonParser {
	public static readonly NETWORK_MODULES = ["requests", "urllib", "http", "socket", "aiohttp"];
	public static readonly FILE_OPERATIONS = ["open", "read", "write", "Path", "os.remove", "shutil"];
	public static readonly SUBPROCESS_PATTERNS = ["subprocess", "os.system", "os.popen"];
	public static readonly DANGEROUS_FUNCTIONS = ["eval", "exec", "compile", "__import__"];
	public static readonly TOOL_INDICATORS: Record<ToolName, Set<string>> = {
		Read: new Set([
			"open",
			"read",
			"readline",
			"readlines",
			"Path.read_text",
			"Path.read_bytes",
			"json.load",
			"yaml.safe_load",
			"configparser",
		]),
		Write: new Set(["write", "writelines", "Path.write_text", "Path.write_bytes", "json.dump", "yaml.dump"]),
		Bash: new Set([
			"subprocess.run",
			"subprocess.call",
			"subprocess.Popen",
			"subprocess.check_output",
			"subprocess.check_call",
			"os.system",
			"os.popen",
			"os.spawn",
			"commands.getoutput",
			"commands.getstatusoutput",
		]),
		Grep: new Set(["re.search", "re.match", "re.findall", "re.finditer", "re.sub", "re.split"]),
		Glob: new Set(["glob.glob", "glob.iglob", "Path.glob", "Path.rglob", "fnmatch.fnmatch", "fnmatch.filter"]),
		Network: new Set([
			"requests.get",
			"requests.post",
			"requests.put",
			"requests.delete",
			"urllib.request.urlopen",
			"urllib.urlopen",
			"http.client.HTTPConnection",
			"http.client.HTTPSConnection",
			"socket.connect",
			"socket.create_connection",
			"aiohttp.ClientSession",
			"httpx.get",
			"httpx.post",
		]),
	};

	public sourceCode: string;
	public tree: PythonAst | null;
	public functions: FunctionInfo[];
	public imports: string[];
	public globalCalls: string[];
	public moduleStrings: string[];
	public classAttributes: ClassAttributeInfo[];

	private readonly treeSitterSetup: TreeSitterSetup;

	constructor(sourceCode = "", treeSitterSetup: TreeSitterSetup = TreeSitterSetup.getInstance()) {
		this.sourceCode = sourceCode;
		this.treeSitterSetup = treeSitterSetup;
		this.tree = null;
		this.functions = [];
		this.imports = [];
		this.globalCalls = [];
		this.moduleStrings = [];
		this.classAttributes = [];
	}

	public async parse(sourceCode?: string): Promise<boolean> {
		if (typeof sourceCode === "string") {
			this.sourceCode = sourceCode;
		}

		this.tree?.tree.delete();
		this.functions = [];
		this.imports = [];
		this.globalCalls = [];
		this.moduleStrings = [];
		this.classAttributes = [];
		this.tree = null;

		const source = this.sourceCode ?? "";
		if (source.trim().length === 0) {
			return true;
		}

		const session = await this.treeSitterSetup.createParser("python");
		try {
			const parsedTree = session.parser.parse(source);
			if (parsedTree === null) {
				return false;
			}
			if (parsedTree.rootNode.hasError) {
				parsedTree.delete();
				return false;
			}

			this.tree = {
				tree: parsedTree,
				rootNode: parsedTree.rootNode,
			};

			this.imports = this.extractImports(parsedTree.rootNode);
			const moduleLevelStrings = this.extractModuleLevelStrings(parsedTree.rootNode);
			this.moduleStrings = moduleLevelStrings.moduleStrings;
			this.classAttributes = moduleLevelStrings.classAttributes;
			this.functions = this.extractFunctions(parsedTree.rootNode, this.imports);
			this.globalCalls = this.extractGlobalCalls(parsedTree.rootNode);
			return true;
		} finally {
			session.dispose();
		}
	}

	public getFunctions(): FunctionInfo[] {
		return [...this.functions];
	}

	public hasSecurityIndicators(): PythonSecurityIndicators {
		const dangerousImportPatterns = [...PythonParser.NETWORK_MODULES, ...PythonParser.SUBPROCESS_PATTERNS];
		return {
			hasNetwork: this.functions.some((func) => func.hasNetworkCalls),
			hasFileOps: this.functions.some((func) => func.hasFileOperations),
			hasSubprocess: this.functions.some((func) => func.hasSubprocess),
			hasEvalExec: this.functions.some((func) => func.hasEvalExec),
			hasDangerousImports: this.imports.some((moduleName) => dangerousImportPatterns.includes(moduleName)),
		};
	}

	public getInferredTools(): ToolInference {
		const inferred: ToolInference = {
			Read: false,
			Write: false,
			Bash: false,
			Grep: false,
			Glob: false,
			Network: false,
		};

		const allCalls = new Set<string>();
		for (const fn of this.functions) {
			for (const call of fn.functionCalls) {
				allCalls.add(call);
			}
		}
		for (const call of this.globalCalls) {
			allCalls.add(call);
		}

		const importBasedTools: Record<string, ToolName> = {
			requests: "Network",
			urllib: "Network",
			aiohttp: "Network",
			httpx: "Network",
			socket: "Network",
			subprocess: "Bash",
			glob: "Glob",
			fnmatch: "Glob",
			re: "Grep",
		};

		for (const moduleName of this.imports) {
			const baseModule = moduleName.split(".", 1)[0] ?? moduleName;
			const mappedTool = importBasedTools[baseModule];
			if (mappedTool !== undefined) {
				inferred[mappedTool] = true;
			}
		}

		for (const [toolName, patterns] of Object.entries(PythonParser.TOOL_INDICATORS) as Array<[ToolName, Set<string>]>) {
			for (const call of allCalls) {
				for (const pattern of patterns) {
					const suffix = pattern.includes(".") ? (pattern.split(".").at(-1) ?? pattern) : pattern;
					if (call.includes(pattern) || call.endsWith(suffix)) {
						inferred[toolName] = true;
						break;
					}
				}
				if (inferred[toolName]) {
					break;
				}
			}
		}

		for (const fn of this.functions) {
			if (fn.hasFileOperations) {
				for (const call of fn.functionCalls) {
					if (["read", "load"].some((readHint) => call.includes(readHint))) {
						inferred.Read = true;
					}
					if (["write", "dump"].some((writeHint) => call.includes(writeHint))) {
						inferred.Write = true;
					}
				}
			}
			if (fn.hasSubprocess) {
				inferred.Bash = true;
			}
			if (fn.hasNetworkCalls) {
				inferred.Network = true;
			}
		}

		return inferred;
	}

	public getDetectedToolsList(): ToolName[] {
		const inferred = this.getInferredTools();
		return (Object.entries(inferred) as Array<[ToolName, boolean]>)
			.filter(([_toolName, detected]) => detected)
			.map(([toolName]) => toolName);
	}

	private extractImports(rootNode: Node): string[] {
		const imports: string[] = [];
		walkNamed(rootNode, (node) => {
			if (node.type === "import_statement") {
				for (const child of node.namedChildren) {
					if (child.type === "dotted_name") {
						imports.push(child.text);
						continue;
					}
					if (child.type === "aliased_import") {
						const nameNode = child.childForFieldName("name") ?? child.firstNamedChild;
						if (nameNode !== null) {
							imports.push(nameNode.text);
						}
					}
				}
				return;
			}

			if (node.type === "import_from_statement") {
				const moduleNode = node.childForFieldName("module_name") ?? node.firstNamedChild;
				if (moduleNode !== null && moduleNode.text.length > 0) {
					imports.push(moduleNode.text);
				}
			}
		});
		return imports;
	}

	private extractModuleLevelStrings(rootNode: Node): {
		moduleStrings: string[];
		classAttributes: ClassAttributeInfo[];
	} {
		const moduleStrings: string[] = [];
		const classAttributes: ClassAttributeInfo[] = [];

		for (const node of rootNode.namedChildren) {
			if (node.type === "expression_statement") {
				const expression = node.firstNamedChild;
				if (expression?.type !== "assignment") {
					continue;
				}
				const valueNode = expression.childForFieldName("right");
				if (valueNode !== null) {
					moduleStrings.push(...collectStringValues(valueNode));
				}
				continue;
			}

			if (node.type !== "class_definition") {
				continue;
			}
			const classBody = node.childForFieldName("body");
			if (classBody === null) {
				continue;
			}
			for (const classNode of classBody.namedChildren) {
				if (classNode.type !== "expression_statement") {
					continue;
				}
				const expression = classNode.firstNamedChild;
				if (expression?.type !== "assignment") {
					continue;
				}
				const targetNode = expression.childForFieldName("left");
				const valueNode = expression.childForFieldName("right");
				if (targetNode?.type !== "identifier" || valueNode?.type !== "string") {
					continue;
				}
				const value = unquotePythonString(valueNode.text);
				moduleStrings.push(value);
				classAttributes.push({
					name: targetNode.text,
					value,
				});
			}
		}

		return {
			moduleStrings,
			classAttributes,
		};
	}

	private extractFunctions(rootNode: Node, imports: string[]): FunctionInfo[] {
		const functions: FunctionInfo[] = [];
		walkNamed(rootNode, (node) => {
			if (node.type !== "function_definition") {
				return;
			}

			const nameNode = node.childForFieldName("name");
			const functionName = nameNode?.text ?? "<anonymous>";
			const parameterNode = node.childForFieldName("parameters");
			const parameters = parseParameters(parameterNode?.text ?? "");

			const functionCalls: string[] = [];
			walkNamed(node, (childNode) => {
				if (childNode.type !== "call") {
					return;
				}
				const callName = extractCallName(childNode);
				if (callName !== null && callName.length > 0) {
					functionCalls.push(callName);
				}
			});

			const assignments: string[] = [];
			walkNamed(node, (childNode) => {
				if (childNode.type !== "assignment") {
					return;
				}
				const targetNode = childNode.childForFieldName("left");
				if (targetNode !== null) {
					assignments.push(...collectAssignedNames(targetNode));
				}
			});

			const sourceCode = node.text;
			functions.push({
				name: functionName,
				parameters,
				docstring: extractDocstring(node),
				lineNumber: node.startPosition.row + 1,
				sourceCode,
				astNode: node,
				hasNetworkCalls: functionCalls.some((call) =>
					PythonParser.NETWORK_MODULES.some((moduleName) => call.includes(moduleName)),
				),
				hasFileOperations: functionCalls.some((call) =>
					PythonParser.FILE_OPERATIONS.some((pattern) => call.includes(pattern)),
				),
				hasSubprocess: functionCalls.some((call) =>
					PythonParser.SUBPROCESS_PATTERNS.some((pattern) => call.includes(pattern)),
				),
				hasEvalExec: functionCalls.some((call) =>
					PythonParser.DANGEROUS_FUNCTIONS.some((dangerousFn) => call.includes(dangerousFn)),
				),
				imports: [...imports],
				functionCalls,
				stringLiterals: collectStringValues(node, 5),
				assignments,
			});
		});

		return functions;
	}

	private extractGlobalCalls(rootNode: Node): string[] {
		const calls: string[] = [];
		for (const node of rootNode.namedChildren) {
			if (node.type !== "expression_statement") {
				continue;
			}
			const expression = node.firstNamedChild;
			if (expression?.type !== "call") {
				continue;
			}
			const callName = extractCallName(expression);
			if (callName !== null && callName.length > 0) {
				calls.push(callName);
			}
		}
		return calls;
	}
}
