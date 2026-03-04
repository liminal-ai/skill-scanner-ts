import type { PythonParser } from "../parser/python-parser.js";
import { isDeepStrictEqual } from "node:util";
import type { Node } from "web-tree-sitter";

function asNode(value: unknown): Node | null {
	if (value !== null && typeof value === "object" && "type" in value && "namedChildren" in value) {
		return value as Node;
	}
	return null;
}

function getBlockStatements(node: Node | null): Node[] {
	if (node === null) {
		return [];
	}
	if (node.type === "block" || node.type === "module") {
		return node.namedChildren;
	}
	const body = node.childForFieldName("body");
	if (body !== null) {
		return getBlockStatements(body);
	}
	return node.namedChildren;
}

export class CFGNode {
	public readonly id: number;
	public readonly astNode: unknown;
	public readonly label: string;
	public readonly predecessors: CFGNode[];
	public readonly successors: CFGNode[];

	constructor(nodeId: number, astNode: unknown, label = "") {
		this.id = nodeId;
		this.astNode = astNode;
		this.label = label;
		this.predecessors = [];
		this.successors = [];
	}

	public toString(): string {
		return `CFGNode(${this.id}, ${this.label})`;
	}
}

export class ControlFlowGraph {
	public nodes: CFGNode[];
	public entry: CFGNode | null;
	public exit: CFGNode | null;

	public nodeCounter: number;

	constructor() {
		this.nodes = [];
		this.entry = null;
		this.exit = null;
		this.nodeCounter = 0;
	}

	public createNode(astNode: unknown, label = ""): CFGNode {
		const node = new CFGNode(this.nodeCounter, astNode, label);
		this.nodeCounter += 1;
		this.nodes.push(node);
		return node;
	}

	public addEdge(fromNode: CFGNode, toNode: CFGNode): void {
		fromNode.successors.push(toNode);
		toNode.predecessors.push(fromNode);
	}

	public getSuccessors(node: CFGNode): CFGNode[] {
		return node.successors;
	}

	public getPredecessors(node: CFGNode): CFGNode[] {
		return node.predecessors;
	}
}

export abstract class DataFlowAnalyzer<T> {
	public readonly parser: PythonParser;
	public cfg: ControlFlowGraph | null;
	public inFacts: Map<number, T>;
	public outFacts: Map<number, T>;

	constructor(parser: PythonParser) {
		this.parser = parser;
		this.cfg = null;
		this.inFacts = new Map();
		this.outFacts = new Map();
	}

	public buildCfg(): ControlFlowGraph {
		const astRoot = this.parser.tree?.rootNode ?? null;
		if (astRoot === null) {
			return new ControlFlowGraph();
		}

		this.inFacts.clear();
		this.outFacts.clear();

		const cfg = new ControlFlowGraph();
		this.buildPythonCfg(astRoot, cfg);
		this.cfg = cfg;
		return cfg;
	}

	protected buildPythonCfg(node: unknown, cfg: ControlFlowGraph): CFGNode {
		const astNode = asNode(node);
		if (astNode === null) {
			return cfg.createNode(node, "unknown");
		}

		if (astNode.type === "module") {
			const entry = cfg.createNode(astNode, "entry");
			cfg.entry = entry;

			let current = entry;
			for (const statement of astNode.namedChildren) {
				const nextNode = this.buildPythonCfg(statement, cfg);
				cfg.addEdge(current, nextNode);
				current = nextNode;
			}

			const exitNode = cfg.createNode(astNode, "exit");
			cfg.exit = exitNode;
			cfg.addEdge(current, exitNode);
			return exitNode;
		}

		if (astNode.type === "function_definition") {
			const entry = cfg.createNode(astNode, "func_entry");
			if (cfg.entry === null) {
				cfg.entry = entry;
			}

			let current = entry;
			for (const statement of getBlockStatements(astNode.childForFieldName("body"))) {
				const nextNode = this.buildPythonCfg(statement, cfg);
				cfg.addEdge(current, nextNode);
				current = nextNode;
			}

			const exitNode = cfg.createNode(astNode, "func_exit");
			if (cfg.exit === null) {
				cfg.exit = exitNode;
			}
			cfg.addEdge(current, exitNode);
			return exitNode;
		}

		if (astNode.type === "if_statement") {
			const condition = astNode.childForFieldName("condition") ?? astNode.firstNamedChild ?? astNode;
			const condNode = cfg.createNode(condition, "if_cond");

			const thenEntry = cfg.createNode(astNode, "then_entry");
			cfg.addEdge(condNode, thenEntry);

			let thenCurrent = thenEntry;
			for (const statement of getBlockStatements(astNode.childForFieldName("consequence"))) {
				const nextNode = this.buildPythonCfg(statement, cfg);
				cfg.addEdge(thenCurrent, nextNode);
				thenCurrent = nextNode;
			}

			const alternatives = astNode.childrenForFieldName("alternative");
			if (alternatives.length > 0) {
				const elseEntry = cfg.createNode(astNode, "else_entry");
				cfg.addEdge(condNode, elseEntry);

				let elseCurrent = elseEntry;
				for (const alternative of alternatives) {
					if (alternative.type === "else_clause") {
						for (const statement of getBlockStatements(alternative.childForFieldName("body"))) {
							const nextNode = this.buildPythonCfg(statement, cfg);
							cfg.addEdge(elseCurrent, nextNode);
							elseCurrent = nextNode;
						}
					} else if (alternative.type === "elif_clause") {
						const nextNode = this.buildPythonCfg(alternative, cfg);
						cfg.addEdge(elseCurrent, nextNode);
						elseCurrent = nextNode;
					}
				}

				const mergeNode = cfg.createNode(astNode, "if_merge");
				cfg.addEdge(thenCurrent, mergeNode);
				cfg.addEdge(elseCurrent, mergeNode);
				return mergeNode;
			}

			const mergeNode = cfg.createNode(astNode, "if_merge");
			cfg.addEdge(thenCurrent, mergeNode);
			cfg.addEdge(condNode, mergeNode);
			return mergeNode;
		}

		if (astNode.type === "elif_clause") {
			const condNode = cfg.createNode(astNode.childForFieldName("condition") ?? astNode, "elif_cond");
			let current = condNode;
			for (const statement of getBlockStatements(astNode.childForFieldName("consequence"))) {
				const nextNode = this.buildPythonCfg(statement, cfg);
				cfg.addEdge(current, nextNode);
				current = nextNode;
			}
			return current;
		}

		if (astNode.type === "while_statement") {
			const condition = astNode.childForFieldName("condition") ?? astNode.firstNamedChild ?? astNode;
			const condNode = cfg.createNode(condition, "while_cond");

			const bodyEntry = cfg.createNode(astNode, "while_body");
			cfg.addEdge(condNode, bodyEntry);

			let bodyCurrent = bodyEntry;
			for (const statement of getBlockStatements(astNode.childForFieldName("body"))) {
				const nextNode = this.buildPythonCfg(statement, cfg);
				cfg.addEdge(bodyCurrent, nextNode);
				bodyCurrent = nextNode;
			}

			cfg.addEdge(bodyCurrent, condNode);
			const exitNode = cfg.createNode(astNode, "while_exit");
			cfg.addEdge(condNode, exitNode);
			return exitNode;
		}

		if (astNode.type === "for_statement") {
			const iterExpr = astNode.childForFieldName("right") ?? astNode.firstNamedChild ?? astNode;
			const iterNode = cfg.createNode(iterExpr, "for_iter");

			const bodyEntry = cfg.createNode(astNode, "for_body");
			cfg.addEdge(iterNode, bodyEntry);

			let bodyCurrent = bodyEntry;
			for (const statement of getBlockStatements(astNode.childForFieldName("body"))) {
				const nextNode = this.buildPythonCfg(statement, cfg);
				cfg.addEdge(bodyCurrent, nextNode);
				bodyCurrent = nextNode;
			}

			cfg.addEdge(bodyCurrent, iterNode);
			const exitNode = cfg.createNode(astNode, "for_exit");
			cfg.addEdge(iterNode, exitNode);
			return exitNode;
		}

		if (astNode.type === "try_statement") {
			const tryEntry = cfg.createNode(astNode, "try_entry");
			let current = tryEntry;

			for (const statement of getBlockStatements(astNode.childForFieldName("body"))) {
				const nextNode = this.buildPythonCfg(statement, cfg);
				cfg.addEdge(current, nextNode);
				current = nextNode;
			}

			for (const clause of astNode.namedChildren) {
				if (clause.type !== "except_clause") {
					continue;
				}

				const handlerEntry = cfg.createNode(clause, "except_entry");
				cfg.addEdge(tryEntry, handlerEntry);
				let handlerCurrent = handlerEntry;
				for (const statement of getBlockStatements(clause.childForFieldName("body"))) {
					const nextNode = this.buildPythonCfg(statement, cfg);
					cfg.addEdge(handlerCurrent, nextNode);
					handlerCurrent = nextNode;
				}
				cfg.addEdge(handlerCurrent, current);
			}

			const finallyClause = astNode.namedChildren.find((child) => child.type === "finally_clause");
			if (finallyClause !== undefined) {
				const finallyEntry = cfg.createNode(finallyClause, "finally_entry");
				cfg.addEdge(current, finallyEntry);
				let finallyCurrent = finallyEntry;
				for (const statement of getBlockStatements(finallyClause.childForFieldName("body"))) {
					const nextNode = this.buildPythonCfg(statement, cfg);
					cfg.addEdge(finallyCurrent, nextNode);
					finallyCurrent = nextNode;
				}
				return finallyCurrent;
			}

			return current;
		}

		return cfg.createNode(astNode, astNode.type);
	}

	public analyze(initialFact: T, forward = true, maxIterationMultiplier = 1000): void {
		if (this.cfg === null) {
			this.buildCfg();
		}
		if (this.cfg === null || this.cfg.nodes.length === 0) {
			return;
		}

		this.inFacts.clear();
		this.outFacts.clear();

		for (const node of this.cfg.nodes) {
			this.inFacts.set(node.id, initialFact);
			this.outFacts.set(node.id, initialFact);
		}

		const worklist = [...this.cfg.nodes];
		const inWorklist = new Set(worklist.map((node) => node.id));

		let iterationCount = 0;
		const cfgSize = this.cfg.nodes.length;
		let effectiveMultiplier = maxIterationMultiplier;
		if (cfgSize >= 20 && cfgSize < 50) {
			effectiveMultiplier = Math.floor(maxIterationMultiplier * 0.8);
		} else if (cfgSize >= 50 && cfgSize < 100) {
			effectiveMultiplier = Math.floor(maxIterationMultiplier * 0.6);
		} else if (cfgSize >= 100 && cfgSize < 200) {
			effectiveMultiplier = Math.floor(maxIterationMultiplier * 0.4);
		} else if (cfgSize >= 200) {
			effectiveMultiplier = Math.floor(maxIterationMultiplier * 0.3);
		}
		const maxIterations = Math.max(1, cfgSize * effectiveMultiplier);

		while (worklist.length > 0) {
			iterationCount += 1;
			if (iterationCount > maxIterations) {
				break;
			}

			const node = worklist.shift();
			if (node === undefined) {
				break;
			}
			inWorklist.delete(node.id);

			if (forward) {
				const predecessorFacts = node.predecessors
					.map((pred) => this.outFacts.get(pred.id))
					.filter((fact): fact is T => fact !== undefined);
				const inFact = predecessorFacts.length > 0 ? this.merge(predecessorFacts) : initialFact;
				this.inFacts.set(node.id, inFact);

				const outFact = this.transfer(node, inFact);
				const previousOut = this.outFacts.get(node.id);
				if (!isDeepStrictEqual(outFact, previousOut)) {
					this.outFacts.set(node.id, outFact);
					for (const successor of node.successors) {
						if (!inWorklist.has(successor.id)) {
							worklist.push(successor);
							inWorklist.add(successor.id);
						}
					}
				}
			} else {
				const successorFacts = node.successors
					.map((succ) => this.inFacts.get(succ.id))
					.filter((fact): fact is T => fact !== undefined);
				const outFact = successorFacts.length > 0 ? this.merge(successorFacts) : initialFact;
				this.outFacts.set(node.id, outFact);

				const inFact = this.transfer(node, outFact);
				const previousIn = this.inFacts.get(node.id);
				if (!isDeepStrictEqual(inFact, previousIn)) {
					this.inFacts.set(node.id, inFact);
					for (const predecessor of node.predecessors) {
						if (!inWorklist.has(predecessor.id)) {
							worklist.push(predecessor);
							inWorklist.add(predecessor.id);
						}
					}
				}
			}
		}
	}

	public transfer(_node: CFGNode, inFact: T): T {
		return inFact;
	}

	public merge(facts: T[]): T {
		const first = facts[0];
		if (first !== undefined) {
			return first;
		}
		throw new Error("merge must be implemented by subclass");
	}

	public getReachingDefinitions(node: CFGNode): T | undefined {
		return this.inFacts.get(node.id) ?? this.inFacts.get(0);
	}
}
