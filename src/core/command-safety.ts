import { basename } from "node:path";

import type { ScanPolicy } from "../policy/scan-policy.js";

const MAX_PATTERN_LENGTH = 1000;

function safeCompile(pattern: string, flags = "", maxLength = MAX_PATTERN_LENGTH): RegExp | null {
	if (pattern.length > maxLength) {
		return null;
	}
	try {
		return new RegExp(pattern, flags);
	} catch {
		return null;
	}
}

const SAFE_COMMANDS = new Set([
	"cat",
	"head",
	"tail",
	"wc",
	"file",
	"stat",
	"ls",
	"dir",
	"tree",
	"grep",
	"rg",
	"ag",
	"ack",
	"fd",
	"locate",
	"which",
	"where",
	"whereis",
	"type",
	"sort",
	"uniq",
	"cut",
	"tr",
	"fold",
	"column",
	"paste",
	"join",
	"diff",
	"comm",
	"fmt",
	"nl",
	"expand",
	"unexpand",
	"echo",
	"printf",
	"true",
	"false",
	"date",
	"cal",
	"uname",
	"hostname",
	"whoami",
	"id",
	"groups",
	"env",
	"printenv",
	"pwd",
	"basename",
	"dirname",
	"realpath",
	"readlink",
	"sha256sum",
	"sha512sum",
	"md5sum",
	"shasum",
	"cksum",
	"b2sum",
	"python",
	"python3",
	"node",
	"ruby",
]);

const CAUTION_COMMANDS = new Set([
	"cp",
	"mv",
	"ln",
	"mkdir",
	"rmdir",
	"touch",
	"chmod",
	"chown",
	"chgrp",
	"sed",
	"awk",
	"gawk",
	"perl",
	"make",
	"cmake",
	"gradle",
	"mvn",
	"dotnet",
	"rustc",
	"apt",
	"apt-get",
	"brew",
	"yum",
	"dnf",
	"pacman",
	"apk",
	"yarn",
	"pnpm",
	"find",
	"less",
	"more",
	"git",
	"npm",
	"pip",
	"pip3",
	"uv",
	"cargo",
	"go",
	"java",
	"javac",
]);

const RISKY_COMMANDS = new Set([
	"rm",
	"dd",
	"mkfs",
	"mount",
	"umount",
	"fdisk",
	"iptables",
	"nft",
	"ufw",
	"systemctl",
	"service",
	"launchctl",
	"crontab",
	"at",
	"ssh",
	"scp",
	"rsync",
	"sftp",
	"docker",
	"podman",
	"kubectl",
	"nc",
	"ncat",
	"netcat",
	"socat",
	"telnet",
	"nmap",
]);

const DANGEROUS_COMMANDS = new Set([
	"curl",
	"wget",
	"eval",
	"exec",
	"source",
	"bash",
	"sh",
	"zsh",
	"dash",
	"fish",
	"csh",
	"tcsh",
	"ksh",
	"sudo",
	"su",
	"doas",
	"base64",
	"openssl",
	"gpg",
]);

const DANGEROUS_ARG_PATTERNS = [
	/-o\s+\/dev\/tcp\//,
	/>(>)?\s*\/etc\//,
	/>\s*\/dev\/null\s*2>&1\s*&/,
	/\$\((?:curl|wget|bash|sh|python|perl|ruby|node|nc|ncat|netcat)[^)]*\)/,
	/`(?:curl|wget|bash|sh|python|perl|ruby|node|nc|ncat|netcat)[^`]*`/,
	/\|\s*(bash|sh|eval|exec|python|curl|wget|nc|ncat|netcat|socat)/,
	/-{1,2}exec\b/,
	/&&\s*(rm|dd|curl|wget|bash|sh)/,
	/\bpython[23]?\s+.*-c\s/,
	/\bnode\s+.*(?:-e|--eval)\s/,
	/\bruby\s+.*-e\s/,
	/\benv\s+.*(?:\/bin\/(?:ba)?sh|\/bin\/(?:z|da|fi)sh)/,
	/\bfind\s+.*-exec(?:dir)?\s/,
	/\b(?:less|more|man)\s+.*!\s*\/bin\//,
	/\bpip[3]?\s+install\s+(?:--index-url|--extra-index-url|-i)\s/,
	/\bgit\s+(?:clone|remote\s+add)\s+.*[;&|]/,
];

const SAFE_GIT_SUBCOMMANDS = new Set([
	"status",
	"log",
	"diff",
	"branch",
	"show",
	"tag",
	"describe",
	"rev-parse",
	"ls-files",
	"remote",
	"fetch",
	"config",
]);

const SAFE_PKG_SUBCOMMANDS = new Set([
	"list",
	"show",
	"info",
	"search",
	"outdated",
	"version",
	"help",
	"config",
	"view",
	"freeze",
]);

const PREFIX_COMMANDS = new Set(["sudo", "su", "doas", "env", "nohup", "nice", "time", "timeout"]);

export enum CommandRisk {
	SAFE = "safe",
	CAUTION = "caution",
	RISKY = "risky",
	DANGEROUS = "dangerous",
}

export interface CommandVerdict {
	risk: CommandRisk;
	reason: string;
	shouldSuppressYara: boolean;
}

export interface CommandContext {
	rawCommand: string;
	baseCommand: string;
	arguments: string[];
	hasPipeline: boolean;
	hasRedirect: boolean;
	hasSubshell: boolean;
	hasBackground: boolean;
	chainedCommands: string[];
	pipeTargets: string[];
}

export function parseCommand(raw: string): CommandContext {
	const normalized = raw.trim();
	const context: CommandContext = {
		rawCommand: normalized,
		baseCommand: "",
		arguments: [],
		hasPipeline: false,
		hasRedirect: false,
		hasSubshell: false,
		hasBackground: false,
		chainedCommands: [],
		pipeTargets: [],
	};

	if (normalized.length === 0) {
		return context;
	}

	context.hasPipeline = /(?<!\|)\|(?!\|)/.test(normalized);
	context.hasRedirect = /[12]?>/.test(normalized);
	context.hasSubshell = normalized.includes("$(") || normalized.replaceAll("``", "").includes("`");

	const rightTrimmed = normalized.trimEnd();
	context.hasBackground = rightTrimmed.endsWith("&") && !rightTrimmed.endsWith("&&");

	context.chainedCommands = normalized
		.split(/\s*(?:&&|\|\||;)\s*/)
		.map((segment) => segment.trim())
		.filter((segment) => segment.length > 0);

	if (context.hasPipeline && context.chainedCommands.length > 0) {
		const pipeParts = context.chainedCommands[0]
			.split(/\s*\|\s*/)
			.map((segment) => segment.trim())
			.filter((segment) => segment.length > 0);
		context.pipeTargets = pipeParts.slice(1);
	}

	const firstPart = context.chainedCommands.length > 0 ? context.chainedCommands[0] : normalized;
	const tokens = firstPart.split(/\s+/).filter((token) => token.length > 0);

	for (let index = 0; index < tokens.length; index += 1) {
		const token = tokens[index];
		if (token === undefined) {
			continue;
		}
		if (token.includes("=") && index === 0) {
			continue;
		}
		if (PREFIX_COMMANDS.has(token)) {
			continue;
		}
		context.baseCommand = basename(token);
		context.arguments = tokens.slice(index + 1);
		break;
	}

	if (context.baseCommand.length === 0 && tokens.length > 0 && tokens[0] !== undefined) {
		context.baseCommand = basename(tokens[0]);
	}

	return context;
}

export function parse_command(raw: string): CommandContext {
	return parseCommand(raw);
}

function shouldUsePolicySet(policySet: Set<string>): boolean {
	return policySet.size > 0;
}

export function evaluateCommand(rawCommand: string, policy: ScanPolicy | null = null): CommandVerdict {
	let safeCommands = SAFE_COMMANDS;
	let cautionCommands = CAUTION_COMMANDS;
	let riskyCommands = RISKY_COMMANDS;
	let dangerousCommands = DANGEROUS_COMMANDS;

	if (policy !== null) {
		if (shouldUsePolicySet(policy.commandSafety.safeCommands)) {
			safeCommands = policy.commandSafety.safeCommands;
		}
		if (shouldUsePolicySet(policy.commandSafety.cautionCommands)) {
			cautionCommands = policy.commandSafety.cautionCommands;
		}
		if (shouldUsePolicySet(policy.commandSafety.riskyCommands)) {
			riskyCommands = policy.commandSafety.riskyCommands;
		}
		if (shouldUsePolicySet(policy.commandSafety.dangerousCommands)) {
			dangerousCommands = policy.commandSafety.dangerousCommands;
		}
	}

	const context = parseCommand(rawCommand);
	if (context.baseCommand.length === 0) {
		return { risk: CommandRisk.SAFE, reason: "Empty command", shouldSuppressYara: true };
	}

	const base = context.baseCommand.toLowerCase();

	for (const pattern of DANGEROUS_ARG_PATTERNS) {
		if (pattern.test(context.rawCommand)) {
			return {
				risk: CommandRisk.DANGEROUS,
				reason: `Dangerous argument pattern detected: ${pattern.source}`,
				shouldSuppressYara: false,
			};
		}
	}

	if (policy !== null) {
		const maxPatternLength = policy.analysisThresholds.maxRegexPatternLength;
		for (const policyPattern of policy.commandSafety.dangerousArgPatterns) {
			const compiled = safeCompile(policyPattern, "", maxPatternLength);
			if (compiled?.test(context.rawCommand)) {
				return {
					risk: CommandRisk.DANGEROUS,
					reason: `Policy dangerous arg pattern matched: ${policyPattern}`,
					shouldSuppressYara: false,
				};
			}
		}
	}

	if (dangerousCommands.has(base)) {
		if (base === "curl" || base === "wget") {
			if (!context.hasPipeline && !context.hasRedirect) {
				return {
					risk: CommandRisk.RISKY,
					reason: `Network command '${base}' used without pipe/redirect (likely display only)`,
					shouldSuppressYara: false,
				};
			}
			return {
				risk: CommandRisk.DANGEROUS,
				reason: `Network command '${base}' with pipe or redirect - possible exfiltration/injection`,
				shouldSuppressYara: false,
			};
		}

		if (base === "base64") {
			if (!context.hasPipeline) {
				return { risk: CommandRisk.CAUTION, reason: "base64 without pipeline", shouldSuppressYara: true };
			}
			return {
				risk: CommandRisk.DANGEROUS,
				reason: "base64 in pipeline - likely obfuscation",
				shouldSuppressYara: false,
			};
		}

		if (base === "bash" || base === "sh" || base === "zsh" || base === "dash" || base === "fish") {
			if (
				context.arguments.length > 0 &&
				!context.hasPipeline &&
				(context.arguments[0]?.endsWith(".sh") === true || context.arguments[0]?.endsWith(".bash") === true)
			) {
				return {
					risk: CommandRisk.CAUTION,
					reason: `Shell executing script file: ${context.arguments[0]}`,
					shouldSuppressYara: true,
				};
			}
			return {
				risk: CommandRisk.DANGEROUS,
				reason: `Shell invocation '${base}' may execute arbitrary code`,
				shouldSuppressYara: false,
			};
		}

		return {
			risk: CommandRisk.DANGEROUS,
			reason: `Dangerous command: '${base}'`,
			shouldSuppressYara: false,
		};
	}

	if (riskyCommands.has(base)) {
		return {
			risk: CommandRisk.RISKY,
			reason: `Risky command: '${base}'`,
			shouldSuppressYara: false,
		};
	}

	if (safeCommands.has(base)) {
		if (context.hasPipeline) {
			const downstreamSegments = [...context.pipeTargets, ...context.chainedCommands.slice(1)];
			for (const segment of downstreamSegments) {
				const segmentBase = basename(segment.split(/\s+/)[0] ?? "").toLowerCase();
				if (dangerousCommands.has(segmentBase) || riskyCommands.has(segmentBase)) {
					return {
						risk: CommandRisk.DANGEROUS,
						reason: `Safe command '${base}' piped to dangerous '${segmentBase}'`,
						shouldSuppressYara: false,
					};
				}
			}
		}

		const argumentsString = context.arguments.join(" ").toLowerCase();
		if (
			argumentsString.includes("--version") ||
			argumentsString.includes("--help") ||
			argumentsString === "-v" ||
			argumentsString === "-h"
		) {
			return {
				risk: CommandRisk.SAFE,
				reason: `Version/help check for '${base}'`,
				shouldSuppressYara: true,
			};
		}

		return {
			risk: CommandRisk.SAFE,
			reason: `Safe command: '${base}'`,
			shouldSuppressYara: true,
		};
	}

	if (cautionCommands.has(base)) {
		if (context.hasPipeline || context.hasSubshell) {
			return {
				risk: CommandRisk.RISKY,
				reason: `Caution command '${base}' with pipeline/subshell`,
				shouldSuppressYara: false,
			};
		}

		if (
			base === "find" &&
			!context.arguments.some(
				(argument) => argument === "-exec" || argument === "-execdir" || argument === "-ok" || argument === "-delete",
			)
		) {
			return { risk: CommandRisk.SAFE, reason: "find without exec/delete", shouldSuppressYara: true };
		}

		if (base === "git" && context.arguments.length > 0 && context.arguments[0] !== undefined) {
			if (SAFE_GIT_SUBCOMMANDS.has(context.arguments[0])) {
				return {
					risk: CommandRisk.SAFE,
					reason: `git ${context.arguments[0]} is read-only`,
					shouldSuppressYara: true,
				};
			}
		}

		if ((base === "less" || base === "more") && !context.hasPipeline) {
			return {
				risk: CommandRisk.SAFE,
				reason: `'${base}' viewing file`,
				shouldSuppressYara: true,
			};
		}

		if (
			(base === "npm" || base === "pip" || base === "pip3" || base === "uv" || base === "cargo" || base === "go") &&
			context.arguments.length > 0 &&
			context.arguments[0] !== undefined &&
			SAFE_PKG_SUBCOMMANDS.has(context.arguments[0])
		) {
			return {
				risk: CommandRisk.SAFE,
				reason: `${base} ${context.arguments[0]} is read-only`,
				shouldSuppressYara: true,
			};
		}

		if ((base === "java" || base === "javac") && !context.hasPipeline) {
			return {
				risk: CommandRisk.CAUTION,
				reason: `'${base}' compilation/execution`,
				shouldSuppressYara: true,
			};
		}

		return {
			risk: CommandRisk.CAUTION,
			reason: `Generally safe command: '${base}'`,
			shouldSuppressYara: true,
		};
	}

	if (context.hasPipeline || context.hasSubshell || context.hasRedirect) {
		return {
			risk: CommandRisk.RISKY,
			reason: `Unknown command '${base}' with shell operators`,
			shouldSuppressYara: false,
		};
	}

	return {
		risk: CommandRisk.CAUTION,
		reason: `Unknown command: '${base}'`,
		shouldSuppressYara: false,
	};
}

export function evaluate_command(rawCommand: string, policy: ScanPolicy | null = null): CommandVerdict {
	return evaluateCommand(rawCommand, policy);
}
