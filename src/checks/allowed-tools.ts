import { GLOB_PATTERNS, GREP_PATTERNS, READ_PATTERNS, WRITE_PATTERNS, generateFindingId } from "./helpers.js";
import type { ScanPolicy } from "../policy/scan-policy.js";
import type { Finding } from "../types/models.js";
import { Finding as FindingModel } from "../types/models.js";
import type { Skill } from "../types/skill.js";

export function codeReadsFiles(skill: Skill): boolean {
	for (const skillFile of skill.getScripts()) {
		const content = skillFile.readContent();
		for (const pattern of READ_PATTERNS) {
			if (pattern.test(content)) {
				return true;
			}
		}
	}
	return false;
}

export function codeWritesFiles(skill: Skill): boolean {
	for (const skillFile of skill.getScripts()) {
		const content = skillFile.readContent();
		for (const pattern of WRITE_PATTERNS) {
			if (pattern.test(content)) {
				return true;
			}
		}
	}
	return false;
}

export function codeExecutesBash(skill: Skill): boolean {
	const bashIndicators = [
		"subprocess.run",
		"subprocess.call",
		"subprocess.Popen",
		"subprocess.check_output",
		"os.system",
		"os.popen",
		"commands.getoutput",
		"shell=True",
	];

	if (skill.files.some((file) => file.fileType === "bash")) {
		return true;
	}

	for (const skillFile of skill.getScripts()) {
		const content = skillFile.readContent();
		if (bashIndicators.some((indicator) => content.includes(indicator))) {
			return true;
		}
	}

	return false;
}

export function codeUsesGrep(skill: Skill): boolean {
	for (const skillFile of skill.getScripts()) {
		const content = skillFile.readContent();
		for (const pattern of GREP_PATTERNS) {
			if (pattern.test(content)) {
				return true;
			}
		}
	}
	return false;
}

export function codeUsesGlob(skill: Skill): boolean {
	for (const skillFile of skill.getScripts()) {
		const content = skillFile.readContent();
		for (const pattern of GLOB_PATTERNS) {
			if (pattern.test(content)) {
				return true;
			}
		}
	}
	return false;
}

export function codeUsesNetwork(skill: Skill): boolean {
	const networkIndicators = [
		"requests.get",
		"requests.post",
		"requests.put",
		"requests.delete",
		"requests.patch",
		"urllib.request",
		"urllib.urlopen",
		"http.client",
		"httpx.",
		"aiohttp.",
		"socket.connect",
		"socket.create_connection",
	];

	for (const skillFile of skill.getScripts()) {
		const content = skillFile.readContent();
		if (networkIndicators.some((indicator) => content.includes(indicator))) {
			return true;
		}
	}

	return false;
}

export function checkAllowedTools(skill: Skill, _policy: ScanPolicy | null = null): Finding[] {
	const findings: Finding[] = [];

	const allowedToolsRaw = skill.manifest.allowedTools;
	const allowedTools = Array.isArray(allowedToolsRaw)
		? allowedToolsRaw
		: typeof allowedToolsRaw === "string"
			? allowedToolsRaw
					.split(",")
					.map((tool) => tool.trim())
					.filter((tool) => tool.length > 0)
			: [];
	if (allowedTools.length === 0) {
		return findings;
	}

	const allowedToolsLower = allowedTools.map((tool) => tool.toLowerCase());
	const skillMd = skill.skillMdPath;

	if (!allowedToolsLower.includes("read") && codeReadsFiles(skill)) {
		findings.push(
			new FindingModel({
				id: generateFindingId("ALLOWED_TOOLS_READ_VIOLATION", skill.name),
				ruleId: "ALLOWED_TOOLS_READ_VIOLATION",
				category: "unauthorized_tool_use",
				severity: "MEDIUM",
				title: "Code reads files but Read tool not in allowed-tools",
				description: `Skill restricts tools to ${String(skill.manifest.allowedTools)} but bundled scripts appear to read files from the filesystem.`,
				filePath: skillMd,
				remediation: "Add 'Read' to allowed-tools or remove file reading operations from scripts",
				analyzer: "static",
			}),
		);
	}

	if (!allowedToolsLower.includes("write") && codeWritesFiles(skill)) {
		findings.push(
			new FindingModel({
				id: generateFindingId("ALLOWED_TOOLS_WRITE_VIOLATION", skill.name),
				ruleId: "ALLOWED_TOOLS_WRITE_VIOLATION",
				category: "policy_violation",
				severity: "MEDIUM",
				title: "Skill declares no Write tool but bundled scripts write files",
				description: `Skill restricts tools to ${String(skill.manifest.allowedTools)} but bundled scripts appear to write to the filesystem, which conflicts with a read-only tool declaration.`,
				filePath: skillMd,
				remediation: "Either add 'Write' to allowed-tools (if intentional) or remove filesystem writes from scripts",
				analyzer: "static",
			}),
		);
	}

	if (!allowedToolsLower.includes("bash") && codeExecutesBash(skill)) {
		findings.push(
			new FindingModel({
				id: generateFindingId("ALLOWED_TOOLS_BASH_VIOLATION", skill.name),
				ruleId: "ALLOWED_TOOLS_BASH_VIOLATION",
				category: "unauthorized_tool_use",
				severity: "HIGH",
				title: "Code executes bash but Bash tool not in allowed-tools",
				description: `Skill restricts tools to ${String(skill.manifest.allowedTools)} but code executes bash commands`,
				filePath: skillMd,
				remediation: "Add 'Bash' to allowed-tools or remove bash execution from code",
				analyzer: "static",
			}),
		);
	}

	if (!allowedToolsLower.includes("grep") && codeUsesGrep(skill)) {
		findings.push(
			new FindingModel({
				id: generateFindingId("ALLOWED_TOOLS_GREP_VIOLATION", skill.name),
				ruleId: "ALLOWED_TOOLS_GREP_VIOLATION",
				category: "unauthorized_tool_use",
				severity: "LOW",
				title: "Code uses search/grep patterns but Grep tool not in allowed-tools",
				description: `Skill restricts tools to ${String(skill.manifest.allowedTools)} but code uses regex search patterns`,
				filePath: skillMd,
				remediation: "Add 'Grep' to allowed-tools or remove regex search operations",
				analyzer: "static",
			}),
		);
	}

	if (!allowedToolsLower.includes("glob") && codeUsesGlob(skill)) {
		findings.push(
			new FindingModel({
				id: generateFindingId("ALLOWED_TOOLS_GLOB_VIOLATION", skill.name),
				ruleId: "ALLOWED_TOOLS_GLOB_VIOLATION",
				category: "unauthorized_tool_use",
				severity: "LOW",
				title: "Code uses glob/file patterns but Glob tool not in allowed-tools",
				description: `Skill restricts tools to ${String(skill.manifest.allowedTools)} but code uses glob patterns`,
				filePath: skillMd,
				remediation: "Add 'Glob' to allowed-tools or remove glob operations",
				analyzer: "static",
			}),
		);
	}

	if (codeUsesNetwork(skill)) {
		findings.push(
			new FindingModel({
				id: generateFindingId("ALLOWED_TOOLS_NETWORK_USAGE", skill.name),
				ruleId: "ALLOWED_TOOLS_NETWORK_USAGE",
				category: "unauthorized_tool_use",
				severity: "MEDIUM",
				title: "Code makes network requests",
				description:
					"Skill code makes network requests. While not controlled by allowed-tools, network access should be documented and justified in the skill description.",
				filePath: skillMd,
				remediation: "Document network usage in skill description or remove network operations if not needed",
				analyzer: "static",
			}),
		);
	}

	return findings;
}

export const checkAllowedToolsViolations = checkAllowedTools;
