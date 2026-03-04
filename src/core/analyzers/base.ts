import { ScanPolicy } from "../../policy/scan-policy.js";
import type { Finding } from "../../types/models.js";
import type { Skill } from "../../types/skill.js";

export type AnalyzerResult = Finding[] | Promise<Finding[]>;

export abstract class BaseAnalyzer {
	public readonly name: string;
	public readonly policy: ScanPolicy;

	constructor(name: string, policy: ScanPolicy = ScanPolicy.default()) {
		this.name = name;
		this.policy = policy;
	}

	public abstract analyze(skill: Skill): AnalyzerResult;

	public getName(): string {
		return this.name;
	}
}
