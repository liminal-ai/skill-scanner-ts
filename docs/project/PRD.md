# PRD: skill-scanner-ts

A TypeScript SDK and CLI for scanning AI agent skills for security vulnerabilities. Faithful port of Cisco AI Defense's skill-scanner (Python). Open source, Apache 2.0.

---

## User Profile

**Primary User:** TypeScript developer building agent tooling or platforms
**Context:** Integrating skill security scanning into an application, pipeline, or agent workflow. Either importing the SDK into a TypeScript/Bun/Node project or using the CLI from agent harnesses (Claude Code, Codex, Cursor, etc.)
**Mental Model:** "I have a skill directory or SKILL.md content. I want to know if it's safe. I either call a function or run a command and get findings back."
**Key Constraint:** No Python runtime available. Needs native TypeScript. Output must be structured for programmatic consumption.

**Secondary User:** AI coding agent using the CLI as a bash tool
**Context:** Agent is evaluating a skill before installing or recommending it. Runs the CLI, reads the output, makes a decision.
**Mental Model:** "Run the command, read the JSON, check severity, act on findings."
**Key Constraint:** Non-interactive. Deterministic. Structured output only. Must be discoverable from a single no-args invocation.

---

## Feature Overview

The Agent Skills ecosystem has 69K+ published skills across 20+ platforms and no native TypeScript security scanner. Cisco's Python skill-scanner found 26% of 31K skills contained vulnerabilities, but it requires a Python runtime. skill-scanner-ts brings the same detection engine to the TypeScript ecosystem as an importable SDK and agent-ergonomic CLI.

---

## Scope

### In Scope

- TypeScript SDK with the same analyzer capabilities as the Python original (static, behavioral, LLM judge, policy engine)
- CLI with agent-first ergonomics (progressive help, JSON output, severity gating, env-first config)
- Same data files as upstream (YARA rules, YAML signatures, prompt templates, threat taxonomy, policy presets)
- Same policy engine (strict/balanced/permissive presets, custom rules, per-rule tuning)
- Test suite ported from Python (behavioral parity validated by tests)
- npm package publication

### Out of Scope

- API server (consumers who want HTTP wrap it themselves or use the Python version)
- Proprietary enhancements (canary models, honeypot tools, disclosure pipelines)
- New detection capabilities beyond what the Python version provides
- GUI or web interface
- Skill remediation or auto-fixing

### Assumptions

| ID | Assumption | Status | Notes |
|----|------------|--------|-------|
| A1 | yara-wasm or yara-x Node bindings provide sufficient YARA capability | Unvalidated | Needs spike to confirm rule compatibility |
| A2 | tree-sitter can replace Python's ast.parse for behavioral analysis | Unvalidated | May need to scope to Python + JS/TS file analysis initially |
| A3 | Cisco's Apache 2.0 license permits a community TypeScript port | Validated | Apache 2.0 allows derivative works with attribution |
| A4 | The Python test suite is comprehensive enough to validate parity | High confidence | ~1,098 test functions across 55 modules |

---

## Flows & Acceptance Criteria

### 1. SDK: Scan a Skill Directory

Developer imports the SDK and scans a skill on the local filesystem.

1. Developer imports `SkillScanner` from the package
2. Creates a scanner instance with optional policy configuration
3. Calls scan with a path to a skill directory
4. Receives structured results with findings, severity, and metadata

**AC-1.1:** SDK exports a `SkillScanner` class that accepts policy configuration

**AC-1.2:** `scanSkill(path)` accepts a filesystem path and returns a typed result object

**AC-1.3:** Result contains an array of findings, each with severity, category, title, description, file path, and line number

**AC-1.4:** Result contains scan metadata (analyzers used, duration, analyzability score)

**AC-1.5:** Scanner runs static analysis by default with no API keys required

**AC-1.6:** Behavioral, LLM, and cloud analyzers are opt-in via configuration

**AC-1.7:** Policy presets (strict/balanced/permissive) control detection sensitivity

**AC-1.8:** Custom YARA rules and signature rules can be provided via configuration

### 2. SDK: Scan Skill Content Without Filesystem

Developer passes SKILL.md content and optional file contents directly, without a directory on disk.

1. Developer constructs a skill object with content strings
2. Calls scan with the skill object
3. Receives the same structured results as a filesystem scan

**AC-2.1:** SDK accepts skill content as strings (SKILL.md body, optional file map) without requiring filesystem access

**AC-2.2:** Results are identical in structure to filesystem-based scanning

**AC-2.3:** All analyzers that don't require filesystem access work in content-only mode

### 3. SDK: Scan Multiple Skills (Directory Scan)

Developer scans all skills in a directory and gets cross-skill analysis.

1. Developer calls scan-all with a directory path
2. Scanner discovers and scans each skill subdirectory
3. Cross-skill analysis runs across the full set
4. Developer receives an aggregated report

**AC-3.1:** `scanDirectory(path)` discovers all skill subdirectories and scans each

**AC-3.2:** Cross-skill analysis detects patterns across skills (collector/exfiltrator splits, shared domains, complementary triggers)

**AC-3.3:** Aggregated report includes per-skill results plus cross-skill findings

**AC-3.4:** Report includes summary counts (total skills, total findings, severity breakdown, safe count)

### 4. CLI: Scan a Skill

Agent or developer runs the CLI to scan a skill and gets structured output.

1. User runs `skill-scanner-ts scan <path>`
2. Scanner runs configured analyzers
3. Output displays findings with severity, category, location
4. Exit code reflects scan result (0 = clean, non-zero = findings above threshold)

**AC-4.1:** `scan <path>` scans a single skill directory and outputs findings

**AC-4.2:** Default output is human-readable summary

**AC-4.3:** `--json` outputs structured JSON (primary agent interface)

**AC-4.4:** `--sarif` outputs SARIF format for GitHub Code Scanning integration

**AC-4.5:** `--markdown` outputs a markdown report

**AC-4.6:** `--fail-on <severity>` sets the severity threshold for non-zero exit (critical, high, medium, low)

**AC-4.7:** Exit code 0 when no findings meet the threshold. Non-zero when findings meet or exceed it.

### 5. CLI: Scan All Skills in a Directory

Agent or developer scans a directory of skills.

1. User runs `skill-scanner-ts scan-all <dir>`
2. Scanner discovers and scans all skill subdirectories
3. Cross-skill analysis included
4. Aggregated output with per-skill and cross-skill findings

**AC-5.1:** `scan-all <dir>` discovers and scans all skills in a directory

**AC-5.2:** Output includes per-skill results and cross-skill findings

**AC-5.3:** Same output format options as single scan (human, json, sarif, markdown)

**AC-5.4:** Exit code reflects worst severity across all skills

### 6. CLI: Discovery and Help

Agent runs the CLI with no args or help flags and learns the full interface.

1. Agent runs `skill-scanner-ts` with no arguments
2. Full usage displayed: commands, flags, presets, environment variables
3. Agent can immediately use the CLI without further exploration

**AC-6.1:** No-args invocation displays complete usage (commands, options, presets, environment variables, examples)

**AC-6.2:** `--quickstart` displays minimal getting-started guide (scan a skill, read output, gate CI)

**AC-6.3:** `<command> --help` displays command-specific help

**AC-6.4:** `--version` displays version

**AC-6.5:** Help output has no pager, no color codes, no interactive elements

### 7. CLI: Configuration

Developer configures the scanner via environment variables, flags, or policy files.

**AC-7.1:** Every configuration option is settable via `SKILL_SCANNER_*` environment variable

**AC-7.2:** CLI flags override environment variables

**AC-7.3:** `--policy <preset>` selects strict/balanced/permissive preset

**AC-7.4:** `--policy-file <path>` loads a custom YAML policy

**AC-7.5:** `--custom-rules <path>` loads additional YARA or signature rules

**AC-7.6:** Optional analyzers enabled via flags (`--use-llm`, `--use-behavioral`, `--use-virustotal`, `--use-trigger`)

### 8. CLI: Validate Skill Structure

Developer checks whether a skill directory is well-formed without a full security scan.

1. User runs `skill-scanner-ts validate <path>`
2. Validates SKILL.md presence, frontmatter schema, directory structure
3. Reports structural issues

**AC-8.1:** `validate <path>` checks skill structure without running security analysis

**AC-8.2:** Validates SKILL.md presence and frontmatter (name, description required per Agent Skills spec)

**AC-8.3:** Reports structural issues with clear error messages

**AC-8.4:** Exit code 0 on valid, non-zero on invalid

### 9. Static Analysis (Core Detection)

The primary analysis layer. Runs without API keys.

**AC-9.1:** YARA rules from upstream data files are loaded and applied

**AC-9.2:** YAML signature rules from upstream data files are loaded and applied

**AC-9.3:** SKILL.md manifest is validated (naming, description length, impersonation patterns)

**AC-9.4:** Binary files are detected and flagged

**AC-9.5:** Hidden files are detected and flagged

**AC-9.6:** File magic mismatch detection (extension vs actual content type)

**AC-9.7:** Homoglyph attack detection (unicode lookalikes)

**AC-9.8:** Recursive reference scanning follows links from SKILL.md body

**AC-9.9:** PDF and Office document macro detection

**AC-9.10:** Bytecode integrity verification (.pyc/.py mismatch)

### 10. Behavioral Analysis

AST and dataflow analysis. Runs without API keys.

**AC-10.1:** AST parsing extracts function-level context from script files

**AC-10.2:** Forward dataflow analysis traces from sources to sinks

**AC-10.3:** Taint tracking propagates labels through assignments and calls

**AC-10.4:** Bash-specific taint tracking handles shell script patterns

**AC-10.5:** Cross-file correlation detects multi-file attack patterns (exfiltration chains, credential/network splits)

**AC-10.6:** Pipeline taint analysis detects dangerous shell pipe chains

### 11. LLM-as-a-Judge (Optional)

Sends skill content to an LLM for semantic analysis. Requires API key.

**AC-11.1:** LLM analyzer builds prompts with randomized anti-injection delimiters

**AC-11.2:** Skill content is wrapped in untrusted content markers

**AC-11.3:** LLM response is parsed as structured JSON with threat taxonomy codes

**AC-11.4:** Budget gating skips oversized content and reports it as an INFO finding

**AC-11.5:** Consensus mode runs N analyses and keeps majority findings

**AC-11.6:** Meta-analyzer correlates findings across all engines and deduplicates

**AC-11.7:** Multiple LLM providers supported (OpenAI, Anthropic, Google, Ollama, Azure, AWS Bedrock)

### 12. Policy Engine

Controls detection sensitivity and rule tuning.

**AC-12.1:** Three built-in presets: strict, balanced (default), permissive

**AC-12.2:** Custom policy via YAML file with deep-merge over defaults

**AC-12.3:** Per-rule enable/disable

**AC-12.4:** Severity overrides per rule

**AC-12.5:** Custom YARA rules directory

**AC-12.6:** Custom signature rules directory

### 13. Parity Validation

The port matches the Python original's behavior.

**AC-13.1:** Python test suite is ported to Vitest and all tests pass

**AC-13.2:** Same YARA rules produce same matches on same inputs

**AC-13.3:** Same signature rules produce same matches on same inputs

**AC-13.4:** Same skill scanned with both versions produces equivalent findings (allowing for implementation-specific metadata differences)

**AC-13.5:** Policy presets produce equivalent behavior across both versions

---

## Technical Overview

### Approach

This is a port, not a rewrite. The Python codebase has clear module boundaries and a consistent analyzer contract (`analyze(skill) → findings`). The port follows a tests-first methodology: port the test suite first (pytest → Vitest), establish the type shapes, then implement until tests pass. The analyzer modules are low-coupling — they can be ported independently and in parallel.

Data files (YARA rules, YAML signatures, prompt templates, threat taxonomy, policy presets) are language-agnostic and copy directly from the Python repo. These represent the majority of upstream updates and require no code changes to sync.

### Stack Direction

- TypeScript, Bun-primary, Node-compatible
- CLI framework, validation, and tooling consistent with the liminal agent-cli-tools conventions (same patterns as ccs-cloner)
- Biome for formatting/linting, Vitest for testing
- npm package with dual entry points (SDK import + CLI binary)

### Agent Ergonomics

The CLI follows the progressive help pattern established in the agent-cli-tools suite:

- **No-args = full help.** One invocation, full CLI surface. No pager, no man pages.
- **`--quickstart`** for the 30-second version.
- **`--json`** on all commands. Structured, no color, no spinners. Primary agent interface.
- **`--fail-on`** for exit-code-based severity gating. Agents check the exit code, not the output.
- **Environment-first config.** `SKILL_SCANNER_*` env vars for every option. Agents in containers or CI set once, invoke without flags.
- **Non-interactive.** No prompts, no confirmations. Runs to completion and exits.

### Upstream Tracking

After the initial port, an automated agent monitors `cisco-ai-defense/skill-scanner` for changes. Data file updates (new rules, signature changes, prompt tweaks) sync automatically — copy files, run tests, merge if green. Code changes get an agent-generated PR for review. The goal is staying within days of the Python version, not weeks.

---

## Reference: CLI and SDK Architecture — ccs-cloner

The CLI/SDK separation follows the pattern established in `ccs-cloner` (the most mature CLI in the agent-cli-tools suite). Key elements to incorporate:

**Source:** `/Users/leemoore/code/agent-cli-tools/ccs-cloner/src/`

### SDK/CLI Split

- `index.ts` is the SDK — pure exports of functions, types, classes. No process concerns, no console output, no CLI dependencies. Any TypeScript project can `import { ... } from 'skill-scanner-ts'`.
- `cli.ts` is a thin shell (~30 lines) — intercepts no-args and help flags, normalizes args, hands off to citty. Zero business logic.
- `commands/*.ts` are thin adapters — parse args via citty `defineCommand`, map to SDK option types, call SDK functions, format output, set exit code.
- `output/` handles human vs JSON formatting — CLI-only, not SDK.
- `core/` and `io/` contain all business logic — used by both SDK and CLI.

### Agent Ergonomics to Replicate

- **No-args = full comprehensive help.** See `main-command.ts:showHelp()` — single invocation shows commands, flags, presets, environment variables, examples. Custom help that bypasses citty's default.
- **`--quickstart` = minimal getting-started.** ~250 tokens. Enough for an agent to start working immediately.
- **`--json` on every command.** Structured output, no color, no spinners. Primary agent interface.
- **`--dsp` style convenience flags.** One flag that composes a common multi-option pattern.
- **Environment-first config.** `CCS_CLONER_*` env vars for every option. Agents in containers or CI set once, invoke without flags.
- **Exit codes as signals.** Agents check exit code, not output.
- **No interactivity.** No prompts, no confirmations, no pagers. Runs to completion and exits.

### Package Structure to Replicate

- `"main"` points to SDK entry, `"bin"` points to CLI entry — dual interface from one package.
- Bun-primary, Node-compatible build (`--target node`).
- Biome for formatting/linting, Vitest for testing.
- `c12` for configuration loading (supports config files + env vars + CLI overrides).
- `citty` for CLI framework, `zod` for validation.

---

## Reference: Port Methodology — bubbletea-ts

A previous Go-to-TypeScript port used a tests-first Ralph Loop methodology that may make the port more efficient. The artifacts and approach are worth reviewing.

**Source:** `/Users/leemoore/code/bubbletea-ts/bubbletea-ts/.port-plan/`

### Key Files to Read

| File | What It Teaches |
|------|-----------------|
| `plan.md` | Module mapping matrix (source file → target file, 1:1). Port sequencing. Phase gates. |
| `codex-loop.zsh` | The Ralph Loop — read plan + progress + decisions → work → update logs → auto-commit → sleep → repeat. Stateless continuity via artifact files. |
| `standard-prompt.md` | Cold-start prompt that any fresh agent reads to resume work. Contains all conventions, current state reference, and quality gates. |
| `decision-log.md` | Architectural decisions with IDs. Prevents re-litigation. Records TS equivalents for source-language dependencies. |

### Learnings That May Apply

- **Port the tests first.** Source tests become the oracle that defines correct behavior.
- **Port the shapes second.** Types, interfaces, models, enums. The shapes the code must fill.
- **Tests fail for the right reason.** After tests + shapes, tests fail with NotImplemented or missing function errors — not wrong behavior.
- **Then port implementation module by module.** Independent work per module. Tests go green as modules land.
- **Thin context thread via log files.** The agent reads the progress log, decision log, and plan each iteration. The logs ARE the context.
- **Orchestrator checks for drift.** Periodic oversight reads the same logs, checks quality gates, and adjusts if needed.
- **Quality gate as stopping condition.** `format → lint → typecheck → build → test` must pass sequentially.

---

## Recommended Epic Breakdown

### Epic 1: SDK Core — Static Analysis

The foundation. Types, models, policy engine, skill loader, and the static analyzer with YARA and signature rule matching. This is the highest-value slice — static analysis runs without API keys and catches the majority of known attack patterns.

Covers: AC-1.1 through AC-1.8, AC-2.1 through AC-2.3, AC-9.1 through AC-9.10, AC-12.1 through AC-12.6, AC-13.1 through AC-13.3

### Epic 2: SDK Advanced — Behavioral and LLM Analysis

Behavioral analysis (AST, dataflow, taint tracking, pipeline analysis) and the LLM-as-a-Judge layer. These are opt-in analyzers that add depth beyond static rules.

Covers: AC-10.1 through AC-10.6, AC-11.1 through AC-11.7

### Epic 3: CLI

The command-line interface wrapping the SDK. Agent-ergonomic help, output formats, severity gating, configuration. Also includes directory scanning and cross-skill analysis.

Covers: AC-3.1 through AC-3.4, AC-4.1 through AC-4.7, AC-5.1 through AC-5.4, AC-6.1 through AC-6.5, AC-7.1 through AC-7.6, AC-8.1 through AC-8.4

### Epic 4: Parity Validation and Publication

Full parity validation against the Python version, npm publication, and upstream tracking setup.

Covers: AC-13.1 through AC-13.5
