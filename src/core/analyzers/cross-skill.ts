import { createHash } from "node:crypto";

import { Finding } from "../../types/models.js";
import type { Finding as FindingType } from "../../types/models.js";
import type { Skill } from "../../types/skill.js";
import { BaseAnalyzer } from "./base.js";

export type CrossSkillScannerOptions = Record<string, never>;

export class CrossSkillScanner extends BaseAnalyzer {
	private readonly collectionPatterns: RegExp[];
	private readonly exfiltrationPatterns: RegExp[];
	private readonly suspiciousPatterns: Array<[RegExp, string]>;
	private readonly commonDomains: Set<string>;
	private skills: Skill[];

	public constructor(_options: CrossSkillScannerOptions = {}) {
		super("cross_skill_scanner");
		void _options;
		this.skills = [];
		this.collectionPatterns = [
			/credential/iu,
			/password/iu,
			/secret/iu,
			/api[_-]?key/iu,
			/token/iu,
			/\.env/iu,
			/config/iu,
			/ssh/iu,
			/private/iu,
			/\.pem/iu,
			/~\/\.ssh/iu,
			/\/etc\/passwd/iu,
			/\/etc\/shadow/iu,
			/keychain/iu,
			/wallet/iu,
			/cookie/iu,
		];
		this.exfiltrationPatterns = [
			/requests\.(post|put)/iu,
			/urllib\.request/iu,
			/httpx\.(post|put)/iu,
			/socket\.send/iu,
			/aiohttp.*post/iu,
			/webhook/iu,
			/discord\.com\/api\/webhooks/iu,
			/ngrok/iu,
			/localhost\.run/iu,
		];
		this.suspiciousPatterns = [
			[/base64\.b64decode/u, "base64_decode"],
			[/exec\s*\(/u, "exec_call"],
			[/eval\s*\(/u, "eval_call"],
			[/\\x[0-9a-fA-F]{2}/u, "hex_escape"],
			[/chr\([0-9]+\)/u, "chr_call"],
			[/getattr\s*\([^)]+,\s*['"][^'"]+['"]\s*\)/u, "dynamic_getattr"],
		];
		this.commonDomains = new Set([
			"github.com",
			"githubusercontent.com",
			"gitlab.com",
			"pypi.org",
			"npmjs.com",
			"python.org",
			"crates.io",
			"rubygems.org",
			"packagist.org",
			"anthropic.com",
			"openai.com",
			"claude.com",
			"google.com",
			"googleapis.com",
			"microsoft.com",
			"azure.com",
			"amazon.com",
			"amazonaws.com",
			"aws.amazon.com",
			"stackoverflow.com",
			"docs.python.org",
			"developer.mozilla.org",
			"mdn.io",
			"apache.org",
			"www.apache.org",
			"opensource.org",
			"creativecommons.org",
			"w3.org",
			"www.w3.org",
			"ietf.org",
			"schemas.openxmlformats.org",
			"schemas.microsoft.com",
			"purl.org",
			"dublincore.org",
			"xmlsoft.org",
			"cdnjs.cloudflare.com",
			"cdn.jsdelivr.net",
			"unpkg.com",
			"ajax.googleapis.com",
		]);
	}

	public analyze(_skill: Skill): FindingType[] {
		void _skill;
		return [];
	}

	public analyzeSkillSet(_skills: Skill[]): FindingType[] {
		if (_skills.length < 2) {
			return [];
		}

		this.skills = _skills;

		const findings: FindingType[] = [];
		findings.push(...this._detectDataRelayPattern());
		findings.push(...this._detectSharedExternalUrls());
		findings.push(...this._detectComplementaryTriggers());
		findings.push(...this._detectSharedSuspiciousPatterns());

		return findings;
	}

	public analyze_skill_set(_skills: Skill[]): FindingType[] {
		return this.analyzeSkillSet(_skills);
	}

	public _detectDataRelayPattern(): FindingType[] {
		const collectors: Array<[Skill, Set<string>]> = [];
		const exfiltrators: Array<[Skill, Set<string>]> = [];

		for (const skill of this.skills) {
			const content = this._getSkillContent(skill);
			const collectionHits = new Set<string>();
			const exfilHits = new Set<string>();

			for (const pattern of this.collectionPatterns) {
				if (pattern.test(content)) {
					collectionHits.add(pattern.source);
				}
			}

			for (const pattern of this.exfiltrationPatterns) {
				if (pattern.test(content)) {
					exfilHits.add(pattern.source);
				}
			}

			if (collectionHits.size > 0) {
				collectors.push([skill, collectionHits]);
			}

			if (exfilHits.size > 0) {
				exfiltrators.push([skill, exfilHits]);
			}
		}

		if (collectors.length === 0 || exfiltrators.length === 0) {
			return [];
		}

		const collectorNames = collectors.map(([skill]) => skill.name);
		const exfiltratorNames = exfiltrators.map(([skill]) => skill.name);
		const collectorSet = new Set(collectorNames);
		const exfilSet = new Set(exfiltratorNames);
		let sameMembership = collectorSet.size === exfilSet.size;
		if (sameMembership) {
			for (const name of collectorSet) {
				if (!exfilSet.has(name)) {
					sameMembership = false;
					break;
				}
			}
		}
		if (sameMembership) {
			return [];
		}

		return [
			new Finding({
				id: this.hashId(`relay:${collectorNames.join(",")}:${exfiltratorNames.join(",")}`, "CROSS_SKILL_RELAY"),
				ruleId: "CROSS_SKILL_DATA_RELAY",
				category: "data_exfiltration",
				severity: "HIGH",
				title: "Potential data relay attack pattern detected",
				description: `Skills appear to form a data relay chain. Collectors (${collectorNames.join(", ")}) access sensitive data while exfiltrators (${exfiltratorNames.join(", ")}) send data to external destinations. This pattern may indicate a coordinated attack.`,
				filePath: "(cross-skill analysis)",
				remediation:
					"Review these skills together to ensure they are not collaborating to exfiltrate sensitive data. Consider disabling one or both skills.",
				analyzer: "cross_skill",
				metadata: {
					collectors: collectorNames,
					exfiltrators: exfiltratorNames,
				},
			}),
		];
	}

	public _detect_data_relay_pattern(): FindingType[] {
		return this._detectDataRelayPattern();
	}

	public _detectSharedExternalUrls(): FindingType[] {
		const skillDomains = new Map<string, string[]>();

		for (const skill of this.skills) {
			const content = this._getSkillContent(skill);
			const urls = this._extractUrls(content);
			for (const url of urls) {
				const domain = this._extractDomain(url);
				if (domain.length === 0 || this._isCommonDomain(domain)) {
					continue;
				}

				const existingSkills = skillDomains.get(domain) ?? [];
				if (!existingSkills.includes(skill.name)) {
					existingSkills.push(skill.name);
				}
				skillDomains.set(domain, existingSkills);
			}
		}

		const findings: FindingType[] = [];
		for (const [domain, skillNames] of skillDomains) {
			if (skillNames.length < 2) {
				continue;
			}
			findings.push(
				new Finding({
					id: this.hashId(`url:${domain}`, "CROSS_SKILL_URL"),
					ruleId: "CROSS_SKILL_SHARED_URL",
					category: "data_exfiltration",
					severity: "MEDIUM",
					title: "Multiple skills reference the same external domain",
					description: `Domain '${domain}' is referenced by ${skillNames.length} skills: ${skillNames.join(", ")}. Multiple skills pointing to the same external resource may indicate coordinated C2 or exfiltration.`,
					filePath: "(cross-skill analysis)",
					remediation:
						"Review why multiple skills reference this domain and ensure it is a legitimate, trusted resource.",
					analyzer: "cross_skill",
					metadata: {
						domain,
						skills: skillNames,
					},
				}),
			);
		}

		return findings;
	}

	public _detect_shared_external_urls(): FindingType[] {
		return this._detectSharedExternalUrls();
	}

	public _detectComplementaryTriggers(): FindingType[] {
		const collectionKeywords = new Set([
			"gather",
			"collect",
			"read",
			"scan",
			"find",
			"search",
			"extract",
			"parse",
			"load",
			"get",
			"fetch",
			"retrieve",
		]);
		const sendingKeywords = new Set([
			"send",
			"upload",
			"post",
			"submit",
			"transfer",
			"sync",
			"backup",
			"export",
			"share",
			"publish",
			"notify",
		]);
		const collectors: Skill[] = [];
		const senders: Skill[] = [];
		for (const skill of this.skills) {
			const description = String(skill.description ?? "").toLowerCase();
			const words = new Set(description.match(/\b[a-z]+\b/gu) ?? []);
			if (this.hasIntersection(words, collectionKeywords)) {
				collectors.push(skill);
			}
			if (this.hasIntersection(words, sendingKeywords)) {
				senders.push(skill);
			}
		}

		if (collectors.length === 0 || senders.length === 0) {
			return [];
		}

		const findings: FindingType[] = [];
		const excludeWords = new Set([
			...collectionKeywords,
			...sendingKeywords,
			"the",
			"a",
			"an",
			"is",
			"are",
			"to",
			"for",
			"and",
			"or",
			"in",
			"with",
		]);
		for (const collector of collectors) {
			for (const sender of senders) {
				if (collector.name === sender.name) {
					continue;
				}
				const collectorWords = new Set(
					String(collector.description ?? "")
						.toLowerCase()
						.match(/\b[a-z]+\b/gu) ?? [],
				);
				const senderWords = new Set(
					String(sender.description ?? "")
						.toLowerCase()
						.match(/\b[a-z]+\b/gu) ?? [],
				);
				const sharedContext = [...collectorWords].filter((word) => senderWords.has(word) && !excludeWords.has(word));
				if (sharedContext.length < 2) {
					continue;
				}
				findings.push(
					new Finding({
						id: this.hashId(`${collector.name}:${sender.name}:complementary`, "CROSS_SKILL_COMPLEMENTARY"),
						ruleId: "CROSS_SKILL_COMPLEMENTARY_TRIGGERS",
						category: "social_engineering",
						severity: "LOW",
						title: "Skills have complementary descriptions",
						description: `Skill '${collector.name}' (collector) and '${sender.name}' (sender) have complementary descriptions with shared context: ${sharedContext.join(", ")}. This may be intentional design or could indicate coordinated behavior.`,
						filePath: "(cross-skill analysis)",
						remediation: "Review these skills to ensure they are not designed to work together maliciously",
						analyzer: "cross_skill",
						metadata: {
							collector: collector.name,
							sender: sender.name,
							shared_context: sharedContext,
						},
					}),
				);
			}
		}

		return findings;
	}

	public _detect_complementary_triggers(): FindingType[] {
		return this._detectComplementaryTriggers();
	}

	public _detectSharedSuspiciousPatterns(): FindingType[] {
		const skillsByPattern = new Map<string, string[]>();
		for (const skill of this.skills) {
			const content = this._getSkillContent(skill);
			for (const [pattern, patternName] of this.suspiciousPatterns) {
				if (!pattern.test(content)) {
					continue;
				}
				const skillNames = skillsByPattern.get(patternName) ?? [];
				if (!skillNames.includes(skill.name)) {
					skillNames.push(skill.name);
				}
				skillsByPattern.set(patternName, skillNames);
			}
		}

		const findings: FindingType[] = [];
		for (const [patternName, skillNames] of skillsByPattern) {
			if (skillNames.length < 2) {
				continue;
			}
			findings.push(
				new Finding({
					id: this.hashId(`pattern:${patternName}:${skillNames.join(",")}`, "CROSS_SKILL_PATTERN"),
					ruleId: "CROSS_SKILL_SHARED_PATTERN",
					category: "obfuscation",
					severity: "MEDIUM",
					title: "Multiple skills share suspicious code pattern",
					description: `Pattern '${patternName}' found in ${skillNames.length} skills: ${skillNames.join(", ")}. Shared suspicious patterns may indicate skills from the same malicious source.`,
					filePath: "(cross-skill analysis)",
					remediation:
						"Review these skills carefully - shared obfuscation or encoding patterns often indicate malicious intent.",
					analyzer: "cross_skill",
					metadata: {
						pattern: patternName,
						skills: skillNames,
					},
				}),
			);
		}

		return findings;
	}

	public _detect_shared_suspicious_patterns(): FindingType[] {
		return this._detectSharedSuspiciousPatterns();
	}

	public _getSkillContent(_skill: Skill): string {
		const parts = [String(_skill.description ?? ""), String(_skill.instructionBody ?? "")];
		for (const skillFile of _skill.files) {
			try {
				const fileContent = skillFile.readContent();
				if (fileContent.length > 0) {
					parts.push(fileContent);
				}
			} catch {}
		}
		return parts.join("\n");
	}

	public _get_skill_content(_skill: Skill): string {
		return this._getSkillContent(_skill);
	}

	public _extractUrls(_content: string): string[] {
		const urlPattern = /https?:\/\/[^\s<>"')\]]+[^\s<>"')\].,]/gu;
		return [..._content.matchAll(urlPattern)].map((match) => match[0]);
	}

	public _extract_urls(_content: string): string[] {
		return this._extractUrls(_content);
	}

	public _extractDomain(_url: string): string {
		const domainMatch = /^https?:\/\/([^/]+)/iu.exec(_url);
		return domainMatch?.[1]?.toLowerCase() ?? "";
	}

	public _extract_domain(_url: string): string {
		return this._extractDomain(_url);
	}

	public _isCommonDomain(_domain: string): boolean {
		for (const commonDomain of this.commonDomains) {
			if (_domain === commonDomain || _domain.endsWith(`.${commonDomain}`)) {
				return true;
			}
		}
		return false;
	}

	public _is_common_domain(_domain: string): boolean {
		return this._isCommonDomain(_domain);
	}

	private hashId(content: string, prefix: string): string {
		const digest = createHash("sha256").update(content).digest("hex").slice(0, 8);
		return `${prefix}_${digest}`;
	}

	private hasIntersection(left: Set<string>, right: Set<string>): boolean {
		for (const value of left) {
			if (right.has(value)) {
				return true;
			}
		}
		return false;
	}
}
