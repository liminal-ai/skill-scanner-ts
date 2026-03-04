import type { Node } from "web-tree-sitter";

export interface SourcePosition {
	line: number;
	column: number;
	offset: number;
}

export interface SourceRange {
	start: SourcePosition;
	end: SourcePosition;
}

export type DataFlowNodeKind = "entry" | "exit" | "statement" | "branch" | "loop" | "call" | "merge";

export interface DataFlowNode {
	id: number;
	kind: DataFlowNodeKind;
	label: string;
	astNode: Node | null;
	filePath?: string;
	range?: SourceRange;
}

export interface CallSite {
	caller?: string;
	callee: string;
	filePath: string;
	lineNumber: number;
	argumentExpressions: string[];
	astNode: Node | null;
	range?: SourceRange;
}

export interface FunctionContext {
	name: string;
	qualifiedName: string;
	filePath: string;
	parameters: string[];
	isEntryPoint: boolean;
	astNode: Node | null;
	calls: CallSite[];
}

export type TaintLabelKind = "param" | "source" | "sink" | "derived" | "unknown";

export interface TaintLabel {
	kind: TaintLabelKind;
	value: string;
	filePath?: string;
	lineNumber?: number;
}

export interface FlowOperation {
	type: string;
	lineNumber?: number;
	target?: string;
	value?: string;
	functionName?: string;
	argument?: string;
	metadata?: Record<string, unknown>;
}
