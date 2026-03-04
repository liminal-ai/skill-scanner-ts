import { defineCommand } from "citty";
import { loadConfiguration } from "../config/configuration-loader.js";
import { validateSkill } from "../core/validator.js";

interface ValidateCommandArgs {
	path: string;
	json?: boolean;
	lenient?: boolean;
	verbose?: boolean;
}

export const validateCommand = defineCommand({
	meta: {
		name: "validate",
		description: "Validate skill structure only",
	},

	args: {
		path: {
			type: "positional",
			description: "Path to skill directory",
			required: true,
		},
		json: {
			type: "boolean",
			description: "Output JSON report",
		},
		lenient: {
			type: "boolean",
			description: "Enable lenient SKILL.md parsing",
		},
		verbose: {
			type: "boolean",
			alias: "v",
			description: "Enable verbose output",
		},
	},

	async run({ args }) {
		const parsedArgs = args as ValidateCommandArgs;

		try {
			const config = await loadConfiguration({
				format: parsedArgs.json ? "json" : undefined,
				lenient: parsedArgs.lenient,
				verbose: parsedArgs.verbose,
			});
			const result = validateSkill(parsedArgs.path);

			if ((config.format ?? "human") === "json") {
				console.log(JSON.stringify(result.toDict(), null, 2));
			} else {
				console.log(formatValidationOutput(result));
			}

			process.exit(result.isValid ? 0 : 1);
		} catch (error) {
			const message = error instanceof Error ? error.message : String(error);
			console.error(`Error: ${message}`);
			process.exit(1);
		}
	},
});

function formatValidationOutput(result: {
	skillDirectory: string;
	isValid: boolean;
	errors: Array<{ message: string }>;
}): string {
	const lines = [`Validation Result: ${result.isValid ? "VALID" : "INVALID"}`, `Skill: ${result.skillDirectory}`];

	if (!result.isValid) {
		lines.push("");
		lines.push("Errors:");
		for (const [index, error] of result.errors.entries()) {
			lines.push(`${String(index + 1)}. ${error.message}`);
		}
	}

	return lines.join("\n");
}
