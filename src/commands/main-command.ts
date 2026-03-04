import { defineCommand } from "citty";
import { scanAllCommand } from "./scan-all-command.js";
import { scanCommand } from "./scan-command.js";
import { validateCommand } from "./validate-command.js";

const VERSION = "0.1.0";

export function showHelp(): void {
	console.log(`skill-scanner-ts v${VERSION} - Security scanner for AI agent skill packages

USAGE
  skill-scanner-ts <command> [options]

COMMANDS
  scan <path>       Scan a single skill
  scan-all <dir>    Scan all skills in a directory
  validate <path>   Validate skill structure only

OUTPUT FORMATS
  default           Human-readable table
  --json            JSON output
  --sarif           SARIF v2.1.0 output
  --markdown        Markdown report

POLICY PRESETS
  strict            Higher sensitivity and stricter checks
  balanced          Default preset
  permissive        Lower sensitivity to reduce noise

GLOBAL OPTIONS
  --help, -h        Show help
  --quickstart      Show short quickstart
  --version         Show version

ENVIRONMENT
  SKILL_SCANNER_POLICY
  SKILL_SCANNER_POLICY_FILE
  SKILL_SCANNER_CUSTOM_RULES
  SKILL_SCANNER_FAIL_ON
  SKILL_SCANNER_FORMAT
  SKILL_SCANNER_USE_LLM
  SKILL_SCANNER_USE_BEHAVIORAL
  SKILL_SCANNER_USE_TRIGGER
  SKILL_SCANNER_USE_VIRUSTOTAL
  SKILL_SCANNER_LLM_PROVIDER
  SKILL_SCANNER_LLM_API_KEY
  SKILL_SCANNER_LLM_MODEL
  SKILL_SCANNER_VIRUSTOTAL_API_KEY
  SKILL_SCANNER_RECURSIVE
  SKILL_SCANNER_CHECK_OVERLAP
  SKILL_SCANNER_LENIENT
  SKILL_SCANNER_VERBOSE

EXAMPLES
  skill-scanner-ts scan ./my-skill
  skill-scanner-ts scan ./my-skill --json --fail-on high
  skill-scanner-ts scan-all ./skills --recursive --sarif
  skill-scanner-ts validate ./my-skill --json

Run "skill-scanner-ts <command> --help" for command-specific options.`);
}

export const mainCommand = defineCommand({
	meta: {
		name: "skill-scanner-ts",
		version: VERSION,
		description: "Security scanner for AI agent skill packages",
	},

	args: {
		help: {
			type: "boolean",
			alias: "h",
			description: "Show help",
		},
		quickstart: {
			type: "boolean",
			description: "Show quickstart guide",
		},
		version: {
			type: "boolean",
			description: "Show version",
		},
	},

	subCommands: {
		scan: scanCommand,
		"scan-all": scanAllCommand,
		validate: validateCommand,
	},

	async run({ args }) {
		if (args.version) {
			console.log(`skill-scanner-ts v${VERSION}`);
			process.exit(0);
			return;
		}

		if (args.help) {
			showHelp();
			process.exit(0);
			return;
		}

		if (args.quickstart) {
			console.log(`skill-scanner-ts quickstart

1) Scan one skill
   skill-scanner-ts scan ./my-skill

2) Read the result
   - SAFE means no HIGH/CRITICAL findings were detected.
   - Use --json for automation or --sarif for code scanning platforms.

3) Gate CI
   skill-scanner-ts scan ./my-skill --fail-on high
   Exit code is 1 when findings meet the threshold.`);
			process.exit(0);
			return;
		}

		showHelp();
		process.exit(0);
		return;
	},
});
