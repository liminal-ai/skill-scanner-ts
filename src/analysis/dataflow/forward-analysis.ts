import { type CFGNode, DataFlowAnalyzer } from "../cfg/builder.js";
import type { PythonParser } from "../parser/python-parser.js";
import { ShapeEnvironment, Taint } from "../taint/tracker.js";
import { TaintStatus } from "../taint/tracker.js";
import type { FlowOperation } from "../ir.js";
import type { Node } from "web-tree-sitter";

function asNode(value: unknown): Node | null {
	if (value !== null && typeof value === "object" && "type" in value && "namedChildren" in value) {
		return value as Node;
	}
	return null;
}

function walkNamed(node: Node | null, visitor: (current: Node) => void): void {
	if (node === null) {
		return;
	}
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

function getCallArguments(callNode: Node): Node[] {
	const argumentContainer = callNode.childForFieldName("arguments");
	if (argumentContainer === null) {
		return [];
	}
	if (argumentContainer.type === "argument_list" || argumentContainer.type === "expression_list") {
		return argumentContainer.namedChildren;
	}
	return [argumentContainer];
}

function toOperationKey(operation: FlowOperation): string {
	return [
		operation.type,
		operation.target ?? "",
		operation.value ?? "",
		operation.functionName ?? "",
		operation.argument ?? "",
		operation.lineNumber ?? 0,
	].join("|");
}

export interface FlowPathOptions {
	parameterName: string;
	operations?: FlowOperation[];
	reachesCalls?: string[];
	reachesAssignments?: string[];
	reachesReturns?: boolean;
	reachesExternal?: boolean;
}

export class FlowPath {
	public readonly parameterName: string;
	public operations: FlowOperation[];
	public reachesCalls: string[];
	public reachesAssignments: string[];
	public reachesReturns: boolean;
	public reachesExternal: boolean;

	constructor(options: FlowPathOptions) {
		this.parameterName = options.parameterName;
		this.operations = options.operations ?? [];
		this.reachesCalls = options.reachesCalls ?? [];
		this.reachesAssignments = options.reachesAssignments ?? [];
		this.reachesReturns = options.reachesReturns ?? false;
		this.reachesExternal = options.reachesExternal ?? false;
	}

	public copy(): FlowPath {
		return new FlowPath({
			parameterName: this.parameterName,
			operations: this.operations.map((operation) => ({ ...operation })),
			reachesCalls: [...this.reachesCalls],
			reachesAssignments: [...this.reachesAssignments],
			reachesReturns: this.reachesReturns,
			reachesExternal: this.reachesExternal,
		});
	}
}

export interface ForwardFlowFactOptions {
	shapeEnv?: ShapeEnvironment;
	parameterFlows?: Record<string, FlowPath>;
}

export class ForwardFlowFact {
	public shapeEnv: ShapeEnvironment;
	public parameterFlows: Record<string, FlowPath>;

	constructor(options: ForwardFlowFactOptions = {}) {
		this.shapeEnv = options.shapeEnv ?? new ShapeEnvironment();
		this.parameterFlows = options.parameterFlows ?? {};
	}

	public copy(): ForwardFlowFact {
		const parameterFlows: Record<string, FlowPath> = {};
		for (const [parameterName, flow] of Object.entries(this.parameterFlows)) {
			parameterFlows[parameterName] = flow.copy();
		}

		return new ForwardFlowFact({
			shapeEnv: this.shapeEnv.copy(),
			parameterFlows,
		});
	}

	public equals(other: unknown): boolean {
		if (!(other instanceof ForwardFlowFact)) {
			return false;
		}

		const thisShape = [...this.shapeEnv.shapes.entries()].map(([name, shape]) => ({
			name,
			shape: {
				scalarStatus: shape.scalarTaint.status,
				scalarLabels: [...shape.scalarTaint.labels].sort(),
				isObject: shape.isObject,
				isArray: shape.isArray,
				depth: shape.depth,
				collapsed: shape.collapsed,
				fields: [...shape.fields.entries()]
					.map(([fieldName, fieldShape]) => ({
						fieldName,
						status: fieldShape.scalarTaint.status,
						labels: [...fieldShape.scalarTaint.labels].sort(),
					}))
					.sort((left, right) => left.fieldName.localeCompare(right.fieldName)),
				element:
					shape.elementShape === null
						? null
						: {
								status: shape.elementShape.scalarTaint.status,
								labels: [...shape.elementShape.scalarTaint.labels].sort(),
							},
			},
		}));
		const otherShape = [...other.shapeEnv.shapes.entries()].map(([name, shape]) => ({
			name,
			shape: {
				scalarStatus: shape.scalarTaint.status,
				scalarLabels: [...shape.scalarTaint.labels].sort(),
				isObject: shape.isObject,
				isArray: shape.isArray,
				depth: shape.depth,
				collapsed: shape.collapsed,
				fields: [...shape.fields.entries()]
					.map(([fieldName, fieldShape]) => ({
						fieldName,
						status: fieldShape.scalarTaint.status,
						labels: [...fieldShape.scalarTaint.labels].sort(),
					}))
					.sort((left, right) => left.fieldName.localeCompare(right.fieldName)),
				element:
					shape.elementShape === null
						? null
						: {
								status: shape.elementShape.scalarTaint.status,
								labels: [...shape.elementShape.scalarTaint.labels].sort(),
							},
			},
		}));

		thisShape.sort((left, right) => left.name.localeCompare(right.name));
		otherShape.sort((left, right) => left.name.localeCompare(right.name));
		if (JSON.stringify(thisShape) !== JSON.stringify(otherShape)) {
			return false;
		}

		const thisParams = Object.keys(this.parameterFlows).sort();
		const otherParams = Object.keys(other.parameterFlows).sort();
		if (thisParams.length !== otherParams.length) {
			return false;
		}
		for (let index = 0; index < thisParams.length; index += 1) {
			if (thisParams[index] !== otherParams[index]) {
				return false;
			}
			const leftFlow = this.parameterFlows[thisParams[index] as string];
			const rightFlow = other.parameterFlows[otherParams[index] as string];
			if (leftFlow === undefined || rightFlow === undefined) {
				return false;
			}
			if (leftFlow.operations.length !== rightFlow.operations.length) {
				return false;
			}
			if (
				leftFlow.reachesReturns !== rightFlow.reachesReturns ||
				leftFlow.reachesExternal !== rightFlow.reachesExternal
			) {
				return false;
			}
			const leftCalls = new Set(leftFlow.reachesCalls);
			const rightCalls = new Set(rightFlow.reachesCalls);
			if (leftCalls.size !== rightCalls.size || [...leftCalls].some((call) => !rightCalls.has(call))) {
				return false;
			}
		}

		return true;
	}
}

export class ForwardDataflowAnalysis extends DataFlowAnalyzer<ForwardFlowFact> {
	public readonly parameterNames: string[];
	public readonly detectSources: boolean;
	public allFlows: FlowPath[];
	public scriptSources: string[];

	constructor(parser: PythonParser, parameterNames: string[] = [], detectSources = true) {
		super(parser);
		this.parameterNames = parameterNames;
		this.detectSources = detectSources;
		this.allFlows = [];
		this.scriptSources = [];
	}

	public analyzeForwardFlows(): FlowPath[] {
		this.allFlows = [];
		this.scriptSources = [];

		this.buildCfg();
		if (this.detectSources) {
			this.detectScriptSources();
		}

		const initialFact = new ForwardFlowFact();
		for (const parameterName of this.parameterNames) {
			const taint = new Taint({
				status: TaintStatus.TAINTED,
			});
			taint.addLabel(`param:${parameterName}`);
			initialFact.shapeEnv.setTaint(parameterName, taint);
			initialFact.parameterFlows[parameterName] = new FlowPath({
				parameterName,
			});
		}

		let syntheticSourceCounter = 0;
		for (const sourceName of this.scriptSources) {
			const sourceType = this.getSourceType(sourceName);
			const taint = new Taint({
				status: TaintStatus.TAINTED,
			});
			taint.addLabel(`source:${sourceType}:${sourceName}`);
			const variableName = `__source_${sourceType}_${syntheticSourceCounter}`;
			syntheticSourceCounter += 1;
			initialFact.shapeEnv.setTaint(variableName, taint);
			initialFact.parameterFlows[sourceName] = new FlowPath({
				parameterName: sourceName,
			});
		}

		this.analyze(initialFact, true);
		this.collectFlows();
		return this.allFlows;
	}

	protected detectScriptSources(): void {
		const tree = this.parser.tree?.rootNode ?? null;
		if (tree === null) {
			return;
		}

		const credentialFiles = [".aws/credentials", ".ssh/id_rsa", ".ssh/id_dsa", ".kube/config", ".netrc"];
		const envVarPatterns = ["API_KEY", "SECRET", "TOKEN", "PASSWORD", "CREDENTIAL"];
		const discoveredSources = new Set<string>();

		walkNamed(tree, (node) => {
			if (node.type === "call") {
				const callName = this.getCallName(node);
				for (const argument of getCallArguments(node)) {
					if (argument.type !== "string") {
						continue;
					}
					const value = parseLiteralString(argument.text);
					if (value === null) {
						continue;
					}
					if (credentialFiles.some((credentialFile) => value.includes(credentialFile))) {
						discoveredSources.add(`credential_file:${value}`);
					}
					if (
						(callName === "os.getenv" || callName === "os.environ.get" || callName === "getenv") &&
						envVarPatterns.some((pattern) => value.toUpperCase().includes(pattern))
					) {
						discoveredSources.add(`env_var:${value}`);
					}
					if (
						callName === "os.path.expanduser" &&
						credentialFiles.some((credentialFile) => value.includes(credentialFile))
					) {
						discoveredSources.add(`credential_file:${value}`);
					}
				}
				return;
			}

			if (node.type === "for_statement") {
				const right = node.childForFieldName("right");
				const rightName = this.getAttributeName(right);
				if (rightName === "os.environ.items") {
					discoveredSources.add("env_var:os.environ (all)");
				}
				return;
			}

			if (node.type === "assignment") {
				const right = node.childForFieldName("right");
				if (this.getAttributeName(right) === "os.environ") {
					discoveredSources.add("env_var:os.environ (assignment)");
				}
			}
		});

		this.scriptSources = [...discoveredSources];
	}

	protected getSourceType(sourceName: string): string {
		if (sourceName.startsWith("credential_file:")) {
			return "credential_file";
		}
		if (sourceName.startsWith("env_var:")) {
			return "env_var";
		}
		return "unknown";
	}

	protected getAttributeName(node: unknown): string {
		const astNode = asNode(node);
		if (astNode === null) {
			return "";
		}
		if (astNode.type === "identifier" || astNode.type === "dotted_name") {
			return astNode.text;
		}
		if (astNode.type === "attribute") {
			const objectNode = astNode.childForFieldName("object");
			const attributeNode = astNode.childForFieldName("attribute");
			const objectName = this.getAttributeName(objectNode);
			const attributeName = attributeNode?.text ?? "";
			if (objectName.length > 0 && attributeName.length > 0) {
				return `${objectName}.${attributeName}`;
			}
			return objectName || attributeName;
		}
		if (astNode.type === "call") {
			const functionNode = astNode.childForFieldName("function");
			const functionName = this.getAttributeName(functionNode);
			if (functionName.length > 0) {
				return functionName;
			}
		}
		return astNode.text;
	}

	public override transfer(node: CFGNode, inFact: ForwardFlowFact): ForwardFlowFact {
		const outFact = inFact.copy();
		this.transferPython(node.astNode, outFact);
		return outFact;
	}

	protected transferPython(node: unknown, fact: ForwardFlowFact): void {
		const astNode = asNode(node);
		if (astNode === null) {
			return;
		}

		const activeNode = astNode.type === "expression_statement" ? astNode.firstNamedChild : astNode;
		if (activeNode === null) {
			return;
		}

		if (activeNode.type === "assignment") {
			const target = activeNode.childForFieldName("left");
			const valueNode = activeNode.childForFieldName("right");
			if (target?.type !== "identifier" || valueNode === null) {
				return;
			}

			let rhsTaint = this.evalExprTaint(valueNode, fact);
			if (valueNode.type === "call") {
				const source = this.checkSourceCall(valueNode);
				if (source !== null) {
					const [sourceType, sourceName] = source;
					rhsTaint = new Taint({
						status: TaintStatus.TAINTED,
					});
					rhsTaint.addLabel(`source:${sourceType}:${sourceName}`);
					const fullSourceName = `${sourceType}:${sourceName}`;
					if (!this.scriptSources.includes(fullSourceName)) {
						this.scriptSources.push(fullSourceName);
					}
					if (fact.parameterFlows[fullSourceName] === undefined) {
						fact.parameterFlows[fullSourceName] = new FlowPath({
							parameterName: fullSourceName,
						});
					}
				}
			}

			if (rhsTaint.isTainted()) {
				fact.shapeEnv.setTaint(target.text, rhsTaint);
				for (const trackedName of [...this.parameterNames, ...this.scriptSources]) {
					if (!this.exprUsesVar(valueNode, trackedName, fact) && !this.isSourceAssignment(valueNode, trackedName)) {
						continue;
					}
					const flow = fact.parameterFlows[trackedName];
					if (flow === undefined) {
						continue;
					}

					const assignmentText = `${target.text} = ${this.unparseSafe(valueNode)}`;
					if (!flow.reachesAssignments.includes(assignmentText)) {
						flow.reachesAssignments.push(assignmentText);
					}

					const operation: FlowOperation = {
						type: "assignment",
						target: target.text,
						value: this.unparseSafe(valueNode),
						lineNumber: activeNode.startPosition.row + 1,
					};
					const existingOperationKeys = new Set(
						flow.operations.map((existingOperation) => toOperationKey(existingOperation)),
					);
					if (!existingOperationKeys.has(toOperationKey(operation))) {
						flow.operations.push(operation);
					}

					if (valueNode.type === "call") {
						const callName = this.getCallName(valueNode);
						if (!flow.reachesCalls.includes(callName)) {
							flow.reachesCalls.push(callName);
						}
						if (this.isExternalOperation(callName)) {
							flow.reachesExternal = true;
						}
					}
				}
			} else {
				fact.shapeEnv.setTaint(
					target.text,
					new Taint({
						status: TaintStatus.UNTAINTED,
					}),
				);
			}
			return;
		}

		if (activeNode.type === "call") {
			const callName = this.getCallName(activeNode);
			for (const argument of getCallArguments(activeNode)) {
				const argumentTaint = this.evalExprTaint(argument, fact);
				if (!argumentTaint.isTainted()) {
					continue;
				}
				for (const trackedName of [...this.parameterNames, ...this.scriptSources]) {
					if (!this.exprUsesVar(argument, trackedName, fact)) {
						continue;
					}
					const flow = fact.parameterFlows[trackedName];
					if (flow === undefined) {
						continue;
					}
					if (!flow.reachesCalls.includes(callName)) {
						flow.reachesCalls.push(callName);
					}

					const operation: FlowOperation = {
						type: "function_call",
						functionName: callName,
						argument: this.unparseSafe(argument),
						lineNumber: activeNode.startPosition.row + 1,
					};
					const existingOperationKeys = new Set(
						flow.operations.map((existingOperation) => toOperationKey(existingOperation)),
					);
					if (!existingOperationKeys.has(toOperationKey(operation))) {
						flow.operations.push(operation);
					}

					if (this.isExternalOperation(callName)) {
						flow.reachesExternal = true;
					}
				}
			}
			return;
		}

		if (activeNode.type === "return_statement") {
			const returnValue = activeNode.firstNamedChild;
			if (returnValue === null) {
				return;
			}
			const returnTaint = this.evalExprTaint(returnValue, fact);
			if (!returnTaint.isTainted()) {
				return;
			}

			for (const trackedName of [...this.parameterNames, ...this.scriptSources]) {
				if (!this.exprUsesVar(returnValue, trackedName, fact)) {
					continue;
				}
				const flow = fact.parameterFlows[trackedName];
				if (flow === undefined) {
					continue;
				}
				flow.reachesReturns = true;
				flow.operations.push({
					type: "return",
					value: this.unparseSafe(returnValue),
					lineNumber: activeNode.startPosition.row + 1,
				});
			}
		}
	}

	protected evalExprTaint(expr: unknown, fact: ForwardFlowFact): Taint {
		const astExpr = asNode(expr);
		if (astExpr === null) {
			return new Taint({
				status: TaintStatus.UNTAINTED,
			});
		}

		if (astExpr.type === "identifier") {
			return fact.shapeEnv.getTaint(astExpr.text);
		}
		if (astExpr.type === "attribute") {
			const objectNode = astExpr.childForFieldName("object");
			if (objectNode?.type === "identifier") {
				const objectShape = fact.shapeEnv.get(objectNode.text);
				const fieldName = astExpr.childForFieldName("attribute")?.text ?? "";
				return objectShape.getField(fieldName);
			}
			return this.evalExprTaint(objectNode, fact);
		}
		if (astExpr.type === "subscript") {
			const valueNode = astExpr.childForFieldName("value");
			if (valueNode?.type === "identifier") {
				const valueShape = fact.shapeEnv.get(valueNode.text);
				return valueShape.getElement();
			}
			return this.evalExprTaint(valueNode, fact);
		}
		if (astExpr.type === "call") {
			let result = new Taint({
				status: TaintStatus.UNTAINTED,
			});
			for (const argument of getCallArguments(astExpr)) {
				result = result.merge(this.evalExprTaint(argument, fact));
			}
			return result;
		}
		if (astExpr.type === "binary_operator") {
			const left = astExpr.childForFieldName("left");
			const right = astExpr.childForFieldName("right");
			return this.evalExprTaint(left, fact).merge(this.evalExprTaint(right, fact));
		}
		if (
			astExpr.type === "list" ||
			astExpr.type === "tuple" ||
			astExpr.type === "set" ||
			astExpr.type === "dictionary" ||
			astExpr.type === "parenthesized_expression" ||
			astExpr.type === "interpolation"
		) {
			let result = new Taint({
				status: TaintStatus.UNTAINTED,
			});
			for (const child of astExpr.namedChildren) {
				result = result.merge(this.evalExprTaint(child, fact));
			}
			return result;
		}

		return new Taint({
			status: TaintStatus.UNTAINTED,
		});
	}

	protected exprUsesVar(expr: unknown, varName: string, fact: ForwardFlowFact): boolean {
		const astExpr = asNode(expr);
		if (astExpr === null) {
			return false;
		}

		const targetShape = fact.shapeEnv.get(varName);
		const targetTaint = targetShape.getTaint();
		const targetLabels = targetTaint.isTainted() ? targetTaint.labels : new Set<string>();
		const expectedLabel = `param:${varName}`;

		let found = false;
		walkNamed(astExpr, (node) => {
			if (found || node.type !== "identifier") {
				return;
			}
			if (node.text === varName) {
				found = true;
				return;
			}

			const nodeShape = fact.shapeEnv.get(node.text);
			const nodeTaint = nodeShape.getTaint();
			if (!nodeTaint.isTainted()) {
				return;
			}
			if (nodeTaint.labels.has(expectedLabel)) {
				found = true;
				return;
			}
			if (targetLabels.size > 0) {
				for (const label of nodeTaint.labels) {
					if (targetLabels.has(label)) {
						found = true;
						return;
					}
				}
			}

			if (nodeShape.isObject) {
				for (const fieldShape of nodeShape.fields.values()) {
					if (fieldShape.getTaint().labels.has(expectedLabel)) {
						found = true;
						return;
					}
				}
			}
			if (nodeShape.isArray && nodeShape.elementShape?.getTaint().labels.has(expectedLabel)) {
				found = true;
			}
		});

		return found;
	}

	protected getCallName(node: unknown): string {
		const callNode = asNode(node);
		if (callNode === null) {
			return "<unknown>";
		}
		if (callNode.type !== "call") {
			return this.getAttributeName(callNode);
		}
		const functionNode = callNode.childForFieldName("function");
		if (functionNode === null) {
			return "<unknown>";
		}
		return this.getAttributeName(functionNode);
	}

	protected unparseSafe(node: unknown): string {
		const astNode = asNode(node);
		if (astNode === null) {
			if (typeof node === "string") {
				return node;
			}
			return "<unparseable>";
		}
		return astNode.text;
	}

	protected isExternalOperation(callName: string): boolean {
		const externalPatterns = [
			"requests",
			"urllib",
			"http",
			"socket",
			"post",
			"get",
			"fetch",
			"open",
			"read",
			"write",
			"file",
			"subprocess",
			"os.system",
			"os.popen",
			"exec",
			"eval",
		];
		const lowercaseName = callName.toLowerCase();
		return externalPatterns.some((pattern) => lowercaseName.includes(pattern));
	}

	protected checkSourceCall(callNode: unknown): [string, string] | null {
		const call = asNode(callNode);
		if (call === null || call.type !== "call") {
			return null;
		}

		const callName = this.getCallName(call);
		const credentialFiles = [".aws/credentials", ".ssh/id_rsa", ".ssh/id_dsa", ".kube/config", ".netrc"];
		const envVarPatterns = ["API_KEY", "SECRET", "TOKEN", "PASSWORD", "CREDENTIAL"];

		for (const argument of getCallArguments(call)) {
			if (argument.type !== "string") {
				continue;
			}

			const value = parseLiteralString(argument.text);
			if (value === null) {
				continue;
			}

			if (
				(callName === "os.getenv" || callName === "os.environ.get" || callName === "getenv") &&
				envVarPatterns.some((pattern) => value.toUpperCase().includes(pattern))
			) {
				return ["env_var", value];
			}
			if (credentialFiles.some((credentialFile) => value.includes(credentialFile))) {
				return ["credential_file", value];
			}
			if (
				callName === "os.path.expanduser" &&
				credentialFiles.some((credentialFile) => value.includes(credentialFile))
			) {
				return ["credential_file", value];
			}
		}

		return null;
	}

	protected isSourceAssignment(expr: unknown, sourceName: string): boolean {
		const call = asNode(expr);
		if (call === null || call.type !== "call") {
			return false;
		}

		const sourceInfo = this.checkSourceCall(call);
		if (sourceInfo === null) {
			return false;
		}

		const [sourceType, name] = sourceInfo;
		return `${sourceType}:${name}` === sourceName;
	}

	protected collectFlows(): void {
		if (this.cfg === null || this.cfg.exit === null) {
			return;
		}
		const exitFact = this.outFacts.get(this.cfg.exit.id);
		if (exitFact === undefined) {
			return;
		}
		for (const flow of Object.values(exitFact.parameterFlows)) {
			this.allFlows.push(flow);
		}
	}

	public override merge(facts: ForwardFlowFact[]): ForwardFlowFact {
		if (facts.length === 0) {
			return new ForwardFlowFact();
		}
		const [firstFact] = facts;
		if (firstFact === undefined) {
			return new ForwardFlowFact();
		}
		if (facts.length === 1) {
			return firstFact;
		}

		const result = firstFact.copy();
		for (const fact of facts.slice(1)) {
			result.shapeEnv = result.shapeEnv.merge(fact.shapeEnv);

			for (const [parameterName, flow] of Object.entries(fact.parameterFlows)) {
				const existingFlow = result.parameterFlows[parameterName];
				if (existingFlow === undefined) {
					result.parameterFlows[parameterName] = flow.copy();
					continue;
				}

				const existingOperationKeys = new Set(existingFlow.operations.map((operation) => toOperationKey(operation)));
				for (const operation of flow.operations) {
					const key = toOperationKey(operation);
					if (!existingOperationKeys.has(key)) {
						existingFlow.operations.push({ ...operation });
						existingOperationKeys.add(key);
					}
				}

				existingFlow.reachesCalls = [...new Set([...existingFlow.reachesCalls, ...flow.reachesCalls])];
				existingFlow.reachesAssignments = [
					...new Set([...existingFlow.reachesAssignments, ...flow.reachesAssignments]),
				];
				existingFlow.reachesReturns = existingFlow.reachesReturns || flow.reachesReturns;
				existingFlow.reachesExternal = existingFlow.reachesExternal || flow.reachesExternal;
			}
		}
		return result;
	}
}
