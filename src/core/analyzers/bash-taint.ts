export enum BashTaintType {
	CREDENTIAL = "CREDENTIAL",
	SENSITIVE_FILE = "SENSITIVE_FILE",
	ENV_VAR = "ENV_VAR",
	NETWORK_INPUT = "NETWORK_INPUT",
	USER_INPUT = "USER_INPUT",
	COMMAND_OUTPUT = "COMMAND_OUTPUT",
}

export interface TaintedVariable {
	name: string;
	taints: Set<BashTaintType>;
	sourceLine: number;
	sourceSnippet: string;
}

export interface BashTaintFlow {
	sourceVar: string;
	sourceLine: number;
	sourceSnippet: string;
	sinkCommand: string;
	sinkLine: number;
	sinkSnippet: string;
	taints: Set<BashTaintType>;
	severity: "CRITICAL" | "HIGH" | "MEDIUM";
}

const CREDENTIAL_FILE_PATTERNS = [
	/(?:cat|head|tail|less|more)\s+[^\s]*(?:\.env|\.pem|\.key|\.crt|credentials|\.ssh|\.aws|\.gnupg|\.netrc|secret|token|password)/i,
	/(?:cat|head|tail|less|more)\s+[^\s]*\/etc\/(?:passwd|shadow|hosts)/,
];

const SENSITIVE_FILE_PATTERNS = [/(?:cat|head|tail|less|more)\s+/];

const ENV_PATTERNS = [
	/\$\{?(?:API_KEY|SECRET|TOKEN|PASSWORD|CREDENTIALS?|AUTH|AWS_SECRET|PRIVATE_KEY|DB_PASS)/i,
	/printenv\s/,
];

const NETWORK_SOURCE_PATTERNS = [/(?:curl|wget)\s/];

const NETWORK_SINK_PATTERN = /(?:curl|wget|nc|ncat|netcat)\b/;
const EXEC_SINK_PATTERN = /(?:eval|exec|bash|sh|zsh|source|python3?|node|ruby|perl)\b/;

const VAR_ASSIGN_CMD_SUB = /^(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)=\$\((.*)\)\s*$/;
const VAR_ASSIGN_BACKTICK = /^(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)=`(.*)`\s*$/;
const VAR_ASSIGN_SIMPLE = /^(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)=(.+)$/;
const VAR_REF = /\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?/g;

function variableReferences(text: string): string[] {
	const refs: string[] = [];
	for (const match of text.matchAll(VAR_REF)) {
		const name = match[1];
		if (name !== undefined) {
			refs.push(name);
		}
	}
	return refs;
}

function classifyCommandTaint(command: string): Set<BashTaintType> {
	const taints = new Set<BashTaintType>();

	for (const pattern of CREDENTIAL_FILE_PATTERNS) {
		if (pattern.test(command)) {
			taints.add(BashTaintType.CREDENTIAL);
			return taints;
		}
	}

	for (const pattern of ENV_PATTERNS) {
		if (pattern.test(command)) {
			taints.add(BashTaintType.ENV_VAR);
		}
	}

	for (const pattern of NETWORK_SOURCE_PATTERNS) {
		if (pattern.test(command)) {
			taints.add(BashTaintType.NETWORK_INPUT);
		}
	}

	for (const pattern of SENSITIVE_FILE_PATTERNS) {
		if (pattern.test(command)) {
			taints.add(BashTaintType.SENSITIVE_FILE);
		}
	}

	if (taints.size === 0) {
		taints.add(BashTaintType.COMMAND_OUTPUT);
	}

	return taints;
}

function trackVariableAssignment(line: string, lineNumber: number, taintedVars: Map<string, TaintedVariable>): void {
	const commandSubMatch = VAR_ASSIGN_CMD_SUB.exec(line) ?? VAR_ASSIGN_BACKTICK.exec(line);
	if (commandSubMatch !== null) {
		const variableName = commandSubMatch[1];
		const command = commandSubMatch[2];
		if (variableName === undefined || command === undefined) {
			return;
		}

		const taints = classifyCommandTaint(command);
		for (const refName of variableReferences(command)) {
			const tainted = taintedVars.get(refName);
			if (tainted !== undefined) {
				for (const taint of tainted.taints) {
					taints.add(taint);
				}
			}
		}

		taintedVars.set(variableName, {
			name: variableName,
			taints,
			sourceLine: lineNumber,
			sourceSnippet: line,
		});
		return;
	}

	const simpleMatch = VAR_ASSIGN_SIMPLE.exec(line);
	if (simpleMatch === null) {
		return;
	}

	const variableName = simpleMatch[1];
	const rhs = simpleMatch[2];
	if (variableName === undefined || rhs === undefined) {
		return;
	}

	const propagatedTaints = new Set<BashTaintType>();
	for (const refName of variableReferences(rhs)) {
		const tainted = taintedVars.get(refName);
		if (tainted !== undefined) {
			for (const taint of tainted.taints) {
				propagatedTaints.add(taint);
			}
		}
	}

	for (const pattern of ENV_PATTERNS) {
		if (pattern.test(rhs)) {
			propagatedTaints.add(BashTaintType.ENV_VAR);
		}
	}

	if (propagatedTaints.size > 0) {
		taintedVars.set(variableName, {
			name: variableName,
			taints: propagatedTaints,
			sourceLine: lineNumber,
			sourceSnippet: line,
		});
	}
}

function checkSinks(
	line: string,
	lineNumber: number,
	taintedVars: Map<string, TaintedVariable>,
	flows: BashTaintFlow[],
): void {
	const referencedTainted: TaintedVariable[] = [];
	for (const refName of variableReferences(line)) {
		const tainted = taintedVars.get(refName);
		if (tainted !== undefined) {
			referencedTainted.push(tainted);
		}
	}

	if (referencedTainted.length === 0) {
		return;
	}

	const isNetworkSink = NETWORK_SINK_PATTERN.test(line);
	const isExecSink = EXEC_SINK_PATTERN.test(line);
	if (!isNetworkSink && !isExecSink) {
		return;
	}

	for (const taintedVar of referencedTainted) {
		const taints = taintedVar.taints;
		let severity: "CRITICAL" | "HIGH" | "MEDIUM" = "MEDIUM";

		if (taints.has(BashTaintType.CREDENTIAL) && isNetworkSink) {
			severity = "CRITICAL";
		} else if (taints.has(BashTaintType.SENSITIVE_FILE) && isNetworkSink) {
			severity = "CRITICAL";
		} else if (taints.has(BashTaintType.ENV_VAR) && isNetworkSink) {
			severity = "HIGH";
		} else if (taints.has(BashTaintType.NETWORK_INPUT) && isExecSink) {
			severity = "HIGH";
		}

		let sinkCommand = "";
		if (isNetworkSink) {
			const match = NETWORK_SINK_PATTERN.exec(line);
			sinkCommand = match?.[0] ?? "";
		} else if (isExecSink) {
			const match = EXEC_SINK_PATTERN.exec(line);
			sinkCommand = match?.[0] ?? "";
		}

		flows.push({
			sourceVar: taintedVar.name,
			sourceLine: taintedVar.sourceLine,
			sourceSnippet: taintedVar.sourceSnippet,
			sinkCommand,
			sinkLine: lineNumber,
			sinkSnippet: line,
			taints: new Set(taints),
			severity,
		});
	}
}

export function analyzeBashScript(content: string, filePath: string): BashTaintFlow[] {
	void filePath;
	const flows: BashTaintFlow[] = [];
	const taintedVars = new Map<string, TaintedVariable>();
	const lines = content.split("\n");

	for (const [index, rawLine] of lines.entries()) {
		const lineNumber = index + 1;
		const line = rawLine.trim();

		if (line.length === 0 || line.startsWith("#")) {
			continue;
		}

		trackVariableAssignment(line, lineNumber, taintedVars);
		checkSinks(line, lineNumber, taintedVars, flows);
	}

	return flows;
}

export function analyze_bash_script(content: string, filePath: string): BashTaintFlow[] {
	return analyzeBashScript(content, filePath);
}
