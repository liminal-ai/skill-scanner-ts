import type { ScanPolicy } from "../policy/scan-policy.js";
import { BytecodeAnalyzer } from "../core/analyzers/bytecode.js";
import type { Finding } from "../types/models.js";
import type { Skill } from "../types/skill.js";

export const BYTECODE_RULE_IDS = ["BYTECODE_NO_SOURCE", "BYTECODE_SOURCE_MISMATCH"] as const;

export function checkBytecode(skill: Skill, policy: ScanPolicy): Finding[] {
	return new BytecodeAnalyzer({ policy }).analyze(skill);
}
