import { describe, expect, test } from "vitest";

import { CFGNode, ControlFlowGraph, DataFlowAnalyzer } from "../../../src/analysis/cfg/builder.js";
import { PythonParser } from "../../../src/analysis/parser/python-parser.js";

class NumericFlowAnalyzer extends DataFlowAnalyzer<number> {
	public override transfer(node: CFGNode, inFact: number): number {
		return inFact + node.id;
	}

	public override merge(facts: number[]): number {
		return Math.max(...facts);
	}
}

describe("CFGNode", () => {
	test("formats node identity for debug output", () => {
		const node = new CFGNode(7, { type: "if_statement" }, "if_cond");
		expect(node.toString()).toBe("CFGNode(7, if_cond)");
	});
});

describe("ControlFlowGraph", () => {
	test("creates nodes and tracks edges", () => {
		const cfg = new ControlFlowGraph();
		const entry = cfg.createNode({ type: "entry" }, "entry");
		const branch = cfg.createNode({ type: "if_statement" }, "if_cond");
		cfg.addEdge(entry, branch);

		expect(cfg.nodes).toHaveLength(2);
		expect(cfg.getSuccessors(entry)).toEqual([branch]);
		expect(cfg.getPredecessors(branch)).toEqual([entry]);
	});
});

describe("DataFlowAnalyzer", () => {
	test("builds cfg for parsed python and runs worklist analysis", async () => {
		const source = ["def run(payload):", "    if payload:", "        return payload", "    return None"].join("\n");

		const parser = new PythonParser(source);
		const parsed = await parser.parse();
		expect(parsed).toBe(true);

		const analyzer = new NumericFlowAnalyzer(parser);
		const cfg = analyzer.buildCfg();
		expect(cfg.nodes.length).toBeGreaterThan(0);
		expect(cfg.entry).not.toBeNull();
		expect(cfg.exit).not.toBeNull();

		analyzer.analyze(0, true);
		expect(cfg.exit).not.toBeNull();
		if (cfg.exit !== null) {
			expect(analyzer.getReachingDefinitions(cfg.exit)).toBeDefined();
		}
	});
});
