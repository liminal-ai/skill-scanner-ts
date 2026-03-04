import type { Node } from "web-tree-sitter";

function isTreeSitterNode(value: unknown): value is Node {
	if (typeof value !== "object" || value === null) {
		return false;
	}
	const nodeLike = value as { type?: unknown; namedChildren?: unknown };
	return typeof nodeLike.type === "string" && Array.isArray(nodeLike.namedChildren);
}

function resolveRootNode(astRoot: unknown): Node | null {
	if (isTreeSitterNode(astRoot)) {
		return astRoot;
	}
	if (typeof astRoot !== "object" || astRoot === null) {
		return null;
	}
	const withRoot = astRoot as { rootNode?: unknown };
	if (isTreeSitterNode(withRoot.rootNode)) {
		return withRoot.rootNode;
	}
	return null;
}

function collectIdentifiers(node: Node): string[] {
	const names: string[] = [];
	if (node.type === "identifier") {
		names.push(node.text);
	}
	for (const child of node.namedChildren) {
		names.push(...collectIdentifiers(child));
	}
	return names;
}

function collectParameterNames(parametersNode: Node | null): string[] {
	if (parametersNode === null) {
		return [];
	}
	const names: string[] = [];
	for (const parameter of parametersNode.namedChildren) {
		if (parameter.type === "identifier") {
			names.push(parameter.text);
			continue;
		}
		const firstIdentifier = parameter.namedChildren.find((child) => child.type === "identifier");
		if (firstIdentifier !== undefined) {
			names.push(firstIdentifier.text);
		}
	}
	return names;
}

export class Scope {
	public readonly parent: Scope | null;
	public readonly symbols: Map<string, unknown>;
	public readonly children: Scope[];

	constructor(parent: Scope | null = null) {
		this.parent = parent;
		this.symbols = new Map<string, unknown>();
		this.children = [];
	}

	public define(name: string, node: unknown): void {
		this.symbols.set(name, node);
	}

	public lookup(name: string): unknown | null {
		if (this.symbols.has(name)) {
			return this.symbols.get(name) ?? null;
		}

		if (this.parent !== null) {
			return this.parent.lookup(name);
		}

		return null;
	}
}

export class NameResolver {
	public astRoot: unknown;
	public readonly globalScope: Scope;
	public currentScope: Scope;
	public readonly nameToDefinition: Map<unknown, unknown>;

	constructor(astRoot: unknown) {
		this.astRoot = astRoot;
		this.globalScope = new Scope();
		this.currentScope = this.globalScope;
		this.nameToDefinition = new Map<unknown, unknown>();
	}

	public resolve(astRoot?: unknown): void {
		if (astRoot !== undefined) {
			this.astRoot = astRoot;
		}

		this.nameToDefinition.clear();
		this.globalScope.symbols.clear();
		this.globalScope.children.splice(0, this.globalScope.children.length);
		this.currentScope = this.globalScope;

		const rootNode = resolveRootNode(this.astRoot);
		if (rootNode === null) {
			return;
		}

		this.visitNode(rootNode, null, null);
	}

	public getDefinition(node: unknown): unknown | null {
		return this.nameToDefinition.get(node) ?? null;
	}

	private visitNode(node: Node, parent: Node | null, fieldName: string | null): void {
		switch (node.type) {
			case "function_definition":
				this.visitFunction(node);
				return;
			case "class_definition":
				this.visitClass(node);
				return;
			case "assignment":
				this.defineAssignment(node);
				break;
			case "import_statement":
				this.defineImport(node);
				return;
			case "import_from_statement":
				this.defineImportFrom(node);
				return;
			case "identifier":
				if (this.shouldResolveIdentifier(parent, fieldName)) {
					this.resolveName(node);
				}
				break;
			default:
				break;
		}

		for (const [index, child] of node.namedChildren.entries()) {
			this.visitNode(child, node, node.fieldNameForNamedChild(index));
		}
	}

	private visitFunction(node: Node): void {
		const nameNode = node.childForFieldName("name");
		if (nameNode?.type === "identifier") {
			this.currentScope.define(nameNode.text, node);
		}

		const functionScope = new Scope(this.currentScope);
		this.currentScope.children.push(functionScope);
		const previousScope = this.currentScope;
		this.currentScope = functionScope;

		const parametersNode = node.childForFieldName("parameters");
		for (const parameterName of collectParameterNames(parametersNode)) {
			this.currentScope.define(parameterName, parametersNode);
		}

		const bodyNode = node.childForFieldName("body");
		if (bodyNode !== null) {
			for (const [index, child] of bodyNode.namedChildren.entries()) {
				this.visitNode(child, bodyNode, bodyNode.fieldNameForNamedChild(index));
			}
		}

		this.currentScope = previousScope;
	}

	private visitClass(node: Node): void {
		const nameNode = node.childForFieldName("name");
		if (nameNode?.type === "identifier") {
			this.currentScope.define(nameNode.text, node);
		}

		const classScope = new Scope(this.currentScope);
		this.currentScope.children.push(classScope);
		const previousScope = this.currentScope;
		this.currentScope = classScope;

		const bodyNode = node.childForFieldName("body");
		if (bodyNode !== null) {
			for (const [index, child] of bodyNode.namedChildren.entries()) {
				this.visitNode(child, bodyNode, bodyNode.fieldNameForNamedChild(index));
			}
		}

		this.currentScope = previousScope;
	}

	private defineAssignment(node: Node): void {
		const targetNode = node.childForFieldName("left");
		if (targetNode === null) {
			return;
		}

		for (const name of collectIdentifiers(targetNode)) {
			this.currentScope.define(name, node);
		}
	}

	private defineImport(node: Node): void {
		for (const imported of node.namedChildren) {
			if (imported.type === "aliased_import") {
				const aliasNode = imported.childForFieldName("alias");
				if (aliasNode?.type === "identifier") {
					this.currentScope.define(aliasNode.text, node);
					continue;
				}
				const nameNode = imported.childForFieldName("name") ?? imported.firstNamedChild;
				if (nameNode !== null) {
					this.currentScope.define(nameNode.text, node);
				}
				continue;
			}
			if (imported.type === "dotted_name") {
				this.currentScope.define(imported.text, node);
			}
		}
	}

	private defineImportFrom(node: Node): void {
		for (const imported of node.childrenForFieldName("name")) {
			if (imported.type === "aliased_import") {
				const aliasNode = imported.childForFieldName("alias");
				if (aliasNode?.type === "identifier") {
					this.currentScope.define(aliasNode.text, node);
					continue;
				}
				const nameNode = imported.childForFieldName("name") ?? imported.firstNamedChild;
				if (nameNode !== null) {
					this.currentScope.define(nameNode.text, node);
				}
				continue;
			}
			this.currentScope.define(imported.text, node);
		}
	}

	private resolveName(node: Node): void {
		const definition = this.currentScope.lookup(node.text);
		if (definition !== null) {
			this.nameToDefinition.set(node, definition);
		}
	}

	private shouldResolveIdentifier(parent: Node | null, fieldName: string | null): boolean {
		if (parent === null) {
			return true;
		}

		if (parent.type === "assignment" && fieldName === "left") {
			return false;
		}
		if (parent.type === "function_definition" && fieldName === "name") {
			return false;
		}
		if (parent.type === "class_definition" && fieldName === "name") {
			return false;
		}
		if (
			parent.type === "aliased_import" ||
			parent.type === "import_statement" ||
			parent.type === "import_from_statement"
		) {
			return false;
		}

		return true;
	}
}
