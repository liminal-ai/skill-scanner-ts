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

function mapTypeName(name: string): TypeKind | null {
	switch (name.toLowerCase()) {
		case TypeKind.UNKNOWN:
			return TypeKind.UNKNOWN;
		case TypeKind.INT:
			return TypeKind.INT;
		case TypeKind.FLOAT:
			return TypeKind.FLOAT;
		case TypeKind.STR:
			return TypeKind.STR;
		case TypeKind.BOOL:
			return TypeKind.BOOL;
		case TypeKind.LIST:
			return TypeKind.LIST;
		case TypeKind.DICT:
			return TypeKind.DICT;
		case TypeKind.TUPLE:
			return TypeKind.TUPLE;
		case TypeKind.SET:
			return TypeKind.SET;
		case TypeKind.NONE:
			return TypeKind.NONE;
		case TypeKind.FUNCTION:
			return TypeKind.FUNCTION;
		case TypeKind.CLASS:
			return TypeKind.CLASS;
		case TypeKind.ANY:
			return TypeKind.ANY;
		default:
			return null;
	}
}

function collectAssignedNames(node: Node): string[] {
	const names: string[] = [];
	if (node.type === "identifier") {
		names.push(node.text);
	}
	for (const child of node.namedChildren) {
		names.push(...collectAssignedNames(child));
	}
	return names;
}

function extractParameterEntries(parametersNode: Node | null): Array<{ name: string; annotation: Node | null }> {
	if (parametersNode === null) {
		return [];
	}

	const entries: Array<{ name: string; annotation: Node | null }> = [];
	for (const parameter of parametersNode.namedChildren) {
		if (parameter.type === "identifier") {
			entries.push({ name: parameter.text, annotation: null });
			continue;
		}

		const nameNode = parameter.namedChildren.find((child) => child.type === "identifier");
		if (nameNode === undefined) {
			continue;
		}
		entries.push({
			name: nameNode.text,
			annotation: parameter.childForFieldName("type"),
		});
	}
	return entries;
}

export enum TypeKind {
	UNKNOWN = "unknown",
	INT = "int",
	FLOAT = "float",
	STR = "str",
	BOOL = "bool",
	LIST = "list",
	DICT = "dict",
	TUPLE = "tuple",
	SET = "set",
	NONE = "none",
	FUNCTION = "function",
	CLASS = "class",
	ANY = "any",
}

export class Type {
	public readonly kind: TypeKind;
	public readonly params: Type[];

	constructor(kind: TypeKind, params: Type[] = []) {
		this.kind = kind;
		this.params = params;
	}

	public toString(): string {
		if (this.params.length === 0) {
			return this.kind;
		}

		return `${this.kind}[${this.params.map((param) => param.toString()).join(", ")}]`;
	}

	public equals(other: unknown): boolean {
		if (!(other instanceof Type)) {
			return false;
		}

		if (this.kind !== other.kind || this.params.length !== other.params.length) {
			return false;
		}

		return this.params.every((param, index) => param.equals(other.params[index]));
	}
}

export class TypeAnalyzer {
	public astRoot: unknown;
	public readonly nodeTypes: Map<unknown, Type>;
	public readonly varTypes: Map<string, Type>;

	constructor(astRoot: unknown) {
		this.astRoot = astRoot;
		this.nodeTypes = new Map<unknown, Type>();
		this.varTypes = new Map<string, Type>();
	}

	public analyze(astRoot?: unknown): void {
		if (astRoot !== undefined) {
			this.astRoot = astRoot;
		}

		this.nodeTypes.clear();
		this.varTypes.clear();

		const rootNode = resolveRootNode(this.astRoot);
		if (rootNode === null) {
			return;
		}

		this.walkAndAnalyze(rootNode);
	}

	public getType(varName: string): Type {
		return this.varTypes.get(varName) ?? new Type(TypeKind.UNKNOWN);
	}

	private walkAndAnalyze(node: Node): void {
		const inferredType = this.inferType(node);
		if (inferredType !== null) {
			this.nodeTypes.set(node, inferredType);
		}

		if (node.type === "function_definition") {
			for (const parameter of extractParameterEntries(node.childForFieldName("parameters"))) {
				const annotationType = this.annotationToType(parameter.annotation);
				this.varTypes.set(parameter.name, annotationType ?? new Type(TypeKind.ANY));
			}
		}

		if (node.type === "assignment") {
			const rhsNode = node.childForFieldName("right");
			const rhsType = rhsNode === null ? new Type(TypeKind.UNKNOWN) : this.resolveNodeType(rhsNode);
			const targetNode = node.childForFieldName("left");
			if (targetNode !== null) {
				for (const targetName of collectAssignedNames(targetNode)) {
					this.varTypes.set(targetName, rhsType);
				}
			}
		}

		for (const child of node.namedChildren) {
			this.walkAndAnalyze(child);
		}
	}

	private resolveNodeType(node: Node): Type {
		const knownType = this.nodeTypes.get(node);
		if (knownType !== undefined) {
			return knownType;
		}
		const inferred = this.inferType(node);
		if (inferred !== null) {
			return inferred;
		}
		return new Type(TypeKind.UNKNOWN);
	}

	private inferType(node: Node): Type | null {
		switch (node.type) {
			case "integer":
				return new Type(TypeKind.INT);
			case "float":
				return new Type(TypeKind.FLOAT);
			case "string":
				return new Type(TypeKind.STR);
			case "true":
			case "false":
				return new Type(TypeKind.BOOL);
			case "none":
				return new Type(TypeKind.NONE);
			case "list":
				return new Type(TypeKind.LIST);
			case "dictionary":
				return new Type(TypeKind.DICT);
			case "tuple":
				return new Type(TypeKind.TUPLE);
			case "set":
				return new Type(TypeKind.SET);
			case "comparison_operator":
			case "boolean_operator":
			case "not_operator":
				return new Type(TypeKind.BOOL);
			case "function_definition":
				return new Type(TypeKind.FUNCTION);
			case "class_definition":
				return new Type(TypeKind.CLASS);
			default:
				return null;
		}
	}

	private annotationToType(annotationNode: Node | null): Type | null {
		if (annotationNode === null) {
			return null;
		}

		if (annotationNode.type === "identifier") {
			const mappedKind = mapTypeName(annotationNode.text);
			return new Type(mappedKind ?? TypeKind.UNKNOWN);
		}

		if (annotationNode.type === "string") {
			const stripped = annotationNode.text.replace(/^['"]|['"]$/gu, "");
			const mappedKind = mapTypeName(stripped);
			return new Type(mappedKind ?? TypeKind.UNKNOWN);
		}

		return new Type(TypeKind.UNKNOWN);
	}
}
