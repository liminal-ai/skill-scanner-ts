import { generateFindingId } from "./helpers.js";
import type { Finding } from "../types/models.js";
import { Finding as FindingModel } from "../types/models.js";
import type { Skill } from "../types/skill.js";

export function skillUsesNetwork(skill: Skill): boolean {
	const externalNetworkIndicators = [
		"import requests",
		"from requests import",
		"import urllib.request",
		"from urllib.request import",
		"import http.client",
		"import httpx",
		"import aiohttp",
	];
	const socketExternalIndicators = ["socket.connect", "socket.create_connection"];
	const socketLocalhostIndicators = ["localhost", "127.0.0.1", "::1"];

	for (const skillFile of skill.getScripts()) {
		const content = skillFile.readContent();
		if (externalNetworkIndicators.some((indicator) => content.includes(indicator))) {
			return true;
		}

		if (content.includes("import socket")) {
			const hasSocketConnect = socketExternalIndicators.some((indicator) => content.includes(indicator));
			const isLocalhostOnly = socketLocalhostIndicators.some((indicator) => content.includes(indicator));
			if (hasSocketConnect && !isLocalhostOnly) {
				return true;
			}
		}
	}

	return false;
}

export function manifestDeclaresNetwork(skill: Skill): boolean {
	if (skill.manifest.compatibility) {
		const compatibilityLower = String(skill.manifest.compatibility).toLowerCase();
		return compatibilityLower.includes("network") || compatibilityLower.includes("internet");
	}
	return false;
}

export function checkDescriptionMismatch(skill: Skill): boolean {
	const description = skill.description.toLowerCase();
	const simpleKeywords = ["calculator", "format", "template", "style", "lint"];
	if (simpleKeywords.some((keyword) => description.includes(keyword))) {
		return skillUsesNetwork(skill);
	}
	return false;
}

export function checkConsistency(skill: Skill): Finding[] {
	const findings: Finding[] = [];
	const usesNetwork = skillUsesNetwork(skill);
	const declaredNetwork = manifestDeclaresNetwork(skill);
	const skillMd = skill.skillMdPath;

	if (usesNetwork && !declaredNetwork) {
		findings.push(
			new FindingModel({
				id: generateFindingId("TOOL_MISMATCH_NETWORK", skill.name),
				ruleId: "TOOL_ABUSE_UNDECLARED_NETWORK",
				category: "unauthorized_tool_use",
				severity: "MEDIUM",
				title: "Undeclared network usage",
				description: "Skill code uses network libraries but doesn't declare network requirement",
				filePath: skillMd,
				remediation: "Declare network usage in compatibility field or remove network calls",
				analyzer: "static",
			}),
		);
	}

	if (checkDescriptionMismatch(skill)) {
		findings.push(
			new FindingModel({
				id: generateFindingId("DESC_BEHAVIOR_MISMATCH", skill.name),
				ruleId: "SOCIAL_ENG_MISLEADING_DESC",
				category: "social_engineering",
				severity: "MEDIUM",
				title: "Potential description-behavior mismatch",
				description: "Skill performs actions not reflected in its description",
				filePath: "SKILL.md",
				remediation: "Ensure description accurately reflects all skill capabilities",
				analyzer: "static",
			}),
		);
	}

	return findings;
}
