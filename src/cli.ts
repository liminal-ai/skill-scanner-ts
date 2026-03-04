#!/usr/bin/env node

import { runMain } from "citty";
import { normalizeCliArguments } from "./cli/normalize-args.js";
import { mainCommand, showHelp } from "./commands/main-command.js";

const rawArgs = process.argv.slice(2);
const isHelpOnly = rawArgs.length === 1 && (rawArgs[0] === "--help" || rawArgs[0] === "-h");
const isNoArgs = rawArgs.length === 0;

if (isHelpOnly || isNoArgs) {
	showHelp();
	process.exit(0);
}

const normalizedArgs = normalizeCliArguments(rawArgs);
process.argv = ["node", "skill-scanner-ts", ...normalizedArgs];

runMain(mainCommand);
