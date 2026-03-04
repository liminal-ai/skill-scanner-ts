import {
	GENERIC_PATTERNS,
	GENERIC_WORDS,
	SPECIFIC_INDICATORS,
	checkDescriptionSpecificity,
	checkGenericPatterns,
	checkKeywordBaiting,
	getSpecificityScore,
} from "../../checks/trigger.js";
import { ScanPolicy } from "../../policy/scan-policy.js";
import type { Finding } from "../../types/models.js";
import type { Skill } from "../../types/skill.js";
import { BaseAnalyzer } from "./base.js";

export interface TriggerAnalyzerOptions {
	policy?: ScanPolicy;
}

export class TriggerAnalyzer extends BaseAnalyzer {
	public static readonly GENERIC_PATTERNS = GENERIC_PATTERNS;
	public static readonly GENERIC_WORDS = GENERIC_WORDS;
	public static readonly SPECIFIC_INDICATORS = SPECIFIC_INDICATORS;

	private readonly compiledPatterns: RegExp[];

	public constructor(options: TriggerAnalyzerOptions = {}) {
		super("trigger_analyzer", options.policy ?? ScanPolicy.default());
		this.compiledPatterns = [...TriggerAnalyzer.GENERIC_PATTERNS];
	}

	public analyze(skill: Skill): Finding[] {
		const findings: Finding[] = [];
		findings.push(...this._checkGenericPatterns(skill));
		findings.push(...this._checkDescriptionSpecificity(skill));
		findings.push(...this._checkKeywordBaiting(skill));
		return findings;
	}

	protected _checkGenericPatterns(skill: Skill): Finding[] {
		void this.compiledPatterns;
		return checkGenericPatterns(skill);
	}

	protected _checkDescriptionSpecificity(skill: Skill): Finding[] {
		return checkDescriptionSpecificity(skill);
	}

	protected _checkKeywordBaiting(skill: Skill): Finding[] {
		return checkKeywordBaiting(skill);
	}

	public getSpecificityScore(description: string): number {
		return getSpecificityScore(description);
	}

	public get_specificity_score(description: string): number {
		return this.getSpecificityScore(description);
	}
}
