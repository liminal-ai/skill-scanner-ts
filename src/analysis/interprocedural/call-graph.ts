import type { FunctionContext } from "../ir.js";
import { dirname, join } from "node:path";
import { existsSync } from "node:fs";

export interface ParameterFlowAcrossFiles {
	reachableFunctions: string[];
	paramInfluencedFunctions: string[];
	crossFileFlows: Array<Record<string, string>>;
	totalFilesInvolved: number;
}

export class CallGraph {
	public functions: Map<string, FunctionContext | unknown>;
	public calls: Array<[string, string]>;
	public entryPoints: Set<string>;

	constructor() {
		this.functions = new Map();
		this.calls = [];
		this.entryPoints = new Set();
	}

	public addFunction(name: string, node: unknown, filePath: string, isEntryPoint = false): void {
		const fullName = `${filePath}::${name}`;
		this.functions.set(fullName, node);
		if (isEntryPoint) {
			this.entryPoints.add(fullName);
		}
	}

	public addCall(caller: string, callee: string): void {
		this.calls.push([caller, callee]);
	}

	public getCallees(funcName: string): string[] {
		return this.calls.filter(([caller]) => caller === funcName).map(([, callee]) => callee);
	}

	public getEntryPoints(): Set<string> {
		return new Set(this.entryPoints);
	}
}

export class CallGraphAnalyzer {
	public readonly callGraph: CallGraph;

	public readonly files: Map<string, string>;
	public readonly importMap: Map<string, string[]>;

	constructor() {
		this.callGraph = new CallGraph();
		this.files = new Map();
		this.importMap = new Map();
	}

	public async addFile(filePath: string, sourceCode: string): Promise<void> {
		this.files.set(filePath, sourceCode);
		this.extractFunctions(filePath, sourceCode);
		this.extractImports(filePath, sourceCode);
	}

	protected extractFunctions(filePath: string, sourceCode: string): void {
		const lines = sourceCode.split(/\r?\n/u);
		let currentClass: {
			name: string;
			indent: number;
		} | null = null;
		const pendingDecorators: string[] = [];

		for (const line of lines) {
			const indentMatch = line.match(/^(\s*)/u);
			const indent = indentMatch?.[0]?.length ?? 0;
			const trimmed = line.trim();

			if (trimmed.length === 0 || trimmed.startsWith("#")) {
				continue;
			}

			if (currentClass !== null && indent <= currentClass.indent && !trimmed.startsWith("@")) {
				currentClass = null;
			}

			if (trimmed.startsWith("@")) {
				if (indent === 0 || (currentClass !== null && indent > currentClass.indent)) {
					pendingDecorators.push(trimmed.slice(1));
				}
				continue;
			}

			const classMatch = line.match(/^(\s*)class\s+([A-Za-z_]\w*)\s*[:(]/u);
			if (classMatch !== null) {
				currentClass = {
					name: classMatch[2] as string,
					indent: (classMatch[1] as string).length,
				};
				pendingDecorators.length = 0;
				continue;
			}

			const functionMatch = line.match(/^(\s*)def\s+([A-Za-z_]\w*)\s*\(/u);
			if (functionMatch === null) {
				pendingDecorators.length = 0;
				continue;
			}

			const functionIndent = (functionMatch[1] as string).length;
			const functionName = functionMatch[2] as string;

			if (currentClass !== null && functionIndent > currentClass.indent) {
				const methodName = `${currentClass.name}.${functionName}`;
				this.callGraph.addFunction(methodName, { type: "method" }, filePath, false);
				pendingDecorators.length = 0;
				continue;
			}

			if (functionIndent === 0) {
				const isEntryPoint = this.isEntryPoint(functionName, [...pendingDecorators]);
				this.callGraph.addFunction(functionName, { type: "function" }, filePath, isEntryPoint);
			}
			pendingDecorators.length = 0;
		}
	}

	protected isEntryPoint(functionName: string, decorators: string[] = []): boolean {
		const normalizedName = functionName.toLowerCase();
		if (["main", "run", "execute", "process", "handle"].includes(normalizedName)) {
			return true;
		}
		if (
			normalizedName.startsWith("main_") ||
			normalizedName.startsWith("run_") ||
			normalizedName.startsWith("execute_") ||
			normalizedName.startsWith("process_") ||
			normalizedName.startsWith("handle_")
		) {
			return true;
		}
		return decorators.length > 0;
	}

	protected extractImports(filePath: string, sourceCode: string): void {
		const importedFiles: string[] = [];
		const importRegex = /^\s*import\s+([A-Za-z_][\w.]*)/gmu;
		const fromImportRegex = /^\s*from\s+([A-Za-z_][\w.]*)\s+import\s+/gmu;

		for (const match of sourceCode.matchAll(importRegex)) {
			const moduleName = match[1];
			if (moduleName === undefined) {
				continue;
			}
			const resolved = this.resolveImport(filePath, moduleName);
			if (resolved !== null) {
				importedFiles.push(resolved);
			}
		}
		for (const match of sourceCode.matchAll(fromImportRegex)) {
			const moduleName = match[1];
			if (moduleName === undefined) {
				continue;
			}
			const resolved = this.resolveImport(filePath, moduleName);
			if (resolved !== null) {
				importedFiles.push(resolved);
			}
		}

		this.importMap.set(filePath, importedFiles);
	}

	protected resolveImport(fromFile: string, moduleName: string): string | null {
		const currentDir = dirname(fromFile);
		const moduleParts = moduleName.split(".");
		for (let index = moduleParts.length; index > 0; index -= 1) {
			const modulePath = join(currentDir, ...moduleParts.slice(0, index));
			const pythonFile = `${modulePath}.py`;
			if (this.files.has(pythonFile) || existsSync(pythonFile)) {
				return pythonFile;
			}

			const initFile = join(modulePath, "__init__.py");
			if (this.files.has(initFile) || existsSync(initFile)) {
				return initFile;
			}
		}
		return null;
	}

	public buildCallGraph(): CallGraph {
		for (const [filePath, sourceCode] of this.files) {
			this.extractImports(filePath, sourceCode);
		}
		for (const [filePath, sourceCode] of this.files) {
			this.extractCalls(filePath, sourceCode);
		}
		return this.callGraph;
	}

	protected extractCalls(filePath: string, sourceCode: string): void {
		const lines = sourceCode.split(/\r?\n/u);
		let currentClass: {
			name: string;
			indent: number;
		} | null = null;
		let currentFunction: {
			fullName: string;
			indent: number;
		} | null = null;

		for (const line of lines) {
			const indentMatch = line.match(/^(\s*)/u);
			const indent = indentMatch?.[0]?.length ?? 0;
			const trimmed = line.trim();

			if (trimmed.length === 0 || trimmed.startsWith("#")) {
				continue;
			}

			if (currentClass !== null && indent <= currentClass.indent) {
				currentClass = null;
			}
			if (currentFunction !== null && indent <= currentFunction.indent && !trimmed.startsWith("@")) {
				currentFunction = null;
			}

			const classMatch = line.match(/^(\s*)class\s+([A-Za-z_]\w*)\s*[:(]/u);
			if (classMatch !== null) {
				currentClass = {
					name: classMatch[2] as string,
					indent: (classMatch[1] as string).length,
				};
				currentFunction = null;
				continue;
			}

			const functionMatch = line.match(/^(\s*)def\s+([A-Za-z_]\w*)\s*\(/u);
			if (functionMatch !== null) {
				const functionIndent = (functionMatch[1] as string).length;
				const functionName = functionMatch[2] as string;
				const callerName =
					currentClass !== null && functionIndent > currentClass.indent
						? `${filePath}::${currentClass.name}.${functionName}`
						: `${filePath}::${functionName}`;
				currentFunction = {
					fullName: callerName,
					indent: functionIndent,
				};
				continue;
			}

			if (currentFunction === null) {
				continue;
			}

			for (const callMatch of trimmed.matchAll(/\b([A-Za-z_][\w.]*)\s*\(/gu)) {
				const rawCall = callMatch[1];
				if (rawCall === undefined) {
					continue;
				}
				if (["if", "for", "while", "return", "def", "class", "with", "except"].includes(rawCall)) {
					continue;
				}

				const callName = this.getCallName(rawCall);
				const resolvedTarget = this.resolveCallTarget(filePath, callName);
				this.callGraph.addCall(currentFunction.fullName, resolvedTarget ?? callName);
			}
		}
	}

	protected extractCallsFromFunction(filePath: string, sourceCode: string, callerName: string): void {
		for (const callMatch of sourceCode.matchAll(/\b([A-Za-z_][\w.]*)\s*\(/gu)) {
			const rawCall = callMatch[1];
			if (rawCall === undefined) {
				continue;
			}
			const callName = this.getCallName(rawCall);
			const resolvedTarget = this.resolveCallTarget(filePath, callName);
			this.callGraph.addCall(callerName, resolvedTarget ?? callName);
		}
	}

	protected getCallName(rawCall: string): string {
		return rawCall.trim();
	}

	protected resolveCallTarget(filePath: string, callName: string): string | null {
		for (const functionName of this.callGraph.functions.keys()) {
			if (functionName.startsWith(`${filePath}::`) && functionName.endsWith(`::${callName}`)) {
				return functionName;
			}
		}

		const importedFiles = this.importMap.get(filePath) ?? [];
		for (const importedFile of importedFiles) {
			const possibleName = `${importedFile}::${callName}`;
			if (this.callGraph.functions.has(possibleName)) {
				return possibleName;
			}
		}

		return null;
	}

	public getReachableFunctions(startFunc: string): string[] {
		const reachable = new Set<string>();
		const visited = new Set<string>();
		const toVisit: string[] = [startFunc];

		while (toVisit.length > 0) {
			const current = toVisit.pop();
			if (current === undefined || visited.has(current)) {
				continue;
			}
			visited.add(current);
			reachable.add(current);

			for (const callee of this.callGraph.getCallees(current)) {
				if (!visited.has(callee)) {
					toVisit.push(callee);
				}
			}
		}

		return [...reachable];
	}

	public analyzeParameterFlowAcrossFiles(entryPoint: string, _paramNames: string[]): ParameterFlowAcrossFiles {
		const reachableFunctions = this.getReachableFunctions(entryPoint);
		const paramInfluencedFunctions = new Set<string>();
		const crossFileFlows: Array<Record<string, string>> = [];

		for (const funcName of reachableFunctions) {
			if (funcName === entryPoint) {
				continue;
			}

			for (const [caller, callee] of this.callGraph.calls) {
				if (callee !== funcName) {
					continue;
				}
				if (caller !== entryPoint && !paramInfluencedFunctions.has(caller)) {
					continue;
				}

				paramInfluencedFunctions.add(funcName);
				const callerFile = caller.includes("::") ? caller.split("::")[0] : "unknown";
				const calleeFile = callee.includes("::") ? callee.split("::")[0] : "unknown";
				if (callerFile !== calleeFile) {
					crossFileFlows.push({
						from_function: caller,
						to_function: callee,
						from_file: callerFile,
						to_file: calleeFile,
					});
				}
			}
		}

		return {
			reachableFunctions,
			paramInfluencedFunctions: [...paramInfluencedFunctions],
			crossFileFlows,
			totalFilesInvolved: new Set(
				reachableFunctions
					.filter((funcName) => funcName.includes("::"))
					.map((funcName) => funcName.split("::")[0] as string),
			).size,
		};
	}

	public getAllFiles(): string[] {
		return [...this.files.keys()];
	}
}
