# Phase 5: CLI + Parity Validation

CLI commands, help system, output formatters, configuration, exit codes. Then parity validation against the Python version. Depends on Phases 1-4 (full SDK must work).

---

## ACs/TCs from Epic

### From Flow 9: CLI Scan Command
- **AC-9.1** — `scan <path>` outputs findings (TC-9.1a, TC-9.1b)
- **AC-9.2** — Default human-readable output (TC-9.2a)
- **AC-9.3** — `--json` structured output (TC-9.3a, TC-9.3b)
- **AC-9.4** — `--sarif` SARIF v2.1 output (TC-9.4a)
- **AC-9.5** — `--markdown` report (TC-9.5a)
- **AC-9.6** — `--fail-on` severity threshold (TC-9.6a, TC-9.6b)

### From Flow 10: CLI Scan-All Command
- **AC-10.1** — `scan-all <dir>` discovers and scans (TC-10.1a, TC-10.1b)
- **AC-10.2** — Per-skill + cross-skill output (TC-10.2a)
- **AC-10.3** — Same format options (TC-10.3a)
- **AC-10.4** — `--fail-on` across all skills (TC-10.4a, TC-10.4b, TC-10.4c)

### From Flow 11: CLI Validate Command
- **AC-11.1** — `validate <path>` checks structure (TC-11.1a, TC-11.1b, TC-11.1c)
- **AC-11.2** — No security analyzers run (TC-11.2a)
- **AC-11.3** — `--json` validation output (TC-11.3a)

### From Flow 12: CLI Discovery and Help
- **AC-12.1** — No-args full help (TC-12.1a, TC-12.1b)
- **AC-12.2** — `--quickstart` minimal guide (TC-12.2a)
- **AC-12.3** — Command-specific help (TC-12.3a)
- **AC-12.4** — `--version` (TC-12.4a)
- **AC-12.5** — Clean output, no pager/color/interactive (TC-12.5a)

### From Flow 13: CLI Configuration
- **AC-13.1** — `SKILL_SCANNER_*` env vars (TC-13.1a, TC-13.1b)
- **AC-13.2** — CLI flags override env (TC-13.2a)
- **AC-13.3** — `--policy <preset>` (TC-13.3a)
- **AC-13.4** — `--policy-file <path>` (TC-13.4a)
- **AC-13.5** — `--custom-rules <path>` (TC-13.5a)
- **AC-13.6** — Analyzer enable flags (TC-13.6a)

### From Flow 14: Parity Contract
- **AC-14.1** — YARA rule parity (TC-14.1a)
- **AC-14.2** — Signature rule parity (TC-14.2a)
- **AC-14.3** — End-to-end parity (TC-14.3a, TC-14.3b, TC-14.3c)
- **AC-14.4** — Preset equivalence (TC-14.4a)
- **AC-14.5** — Ported test suite passes (TC-14.5a)

---

## Stage 5A: Output Formatters

### What This Stage Delivers
All output formatters — JSON, SARIF, Markdown, human-readable table. These are CLI-only (not part of the SDK). After this stage, scan results can be formatted in all required output modes.

### Module Mapping

| Python Source | TS Target | Lines | Notes |
|---|---|---|---|
| `core/reporters/json_reporter.py` | `src/output/json-formatter.ts` | 65 | Simplest — JSON.stringify with formatting |
| `core/reporters/markdown_reporter.py` | `src/output/markdown-formatter.ts` | 350 | Markdown table + details |
| `core/reporters/sarif_reporter.py` | `src/output/sarif-formatter.ts` | 237 | SARIF v2.1.0 schema |
| `core/reporters/table_reporter.py` | `src/output/table-formatter.ts` | 213 | Human-readable summary |
| (skip) `core/reporters/html_reporter.py` | — | 477 | Out of scope |

### ccs-cloner Pattern

Follow ccs-cloner's `output/clone-result-formatter.ts` pattern:
- Formatters are pure functions: `format(result, options) → string`
- JSON formatter handles both `ScanResult` (single) and `Report` (multi-skill)
- `--json` flag means no color, no decoration, just the JSON
- Human formatter is the default — table with severity counts and finding summary

### SARIF Notes

SARIF v2.1.0 is a JSON schema for static analysis results. Read `sarif_reporter.py` for the structure. Key elements: `$schema`, `version`, `runs[]` with `tool`, `results[]`, `artifacts[]`. GitHub Code Scanning consumes SARIF directly.

### Skeleton → Tests → Implementation

**Skeleton:** Four formatter functions with stubs.

**Tests:** Port from `test_reporters.py` (241 lines). Tests verify output shape — JSON parses correctly, SARIF validates against schema, markdown has expected sections, table has expected columns.

**Implementation:** JSON is trivial (serialize ScanResult/Report). Table is string formatting. Markdown is template interpolation. SARIF requires conforming to the schema — port from Python carefully.

---

## Stage 5B: CLI

### What This Stage Delivers
The command-line interface — `scan`, `scan-all`, `validate` commands, help system, configuration, exit codes. This is largely a **rewrite** using citty/c12 rather than a port of the argparse-based Python CLI.

### Module Mapping

| Python Source | TS Target | Lines | Notes |
|---|---|---|---|
| `cli/cli.py` | **Rewrite as ccs-cloner pattern:** | 873 | |
| | `src/cli.ts` | — | Thin shell: intercept no-args/help, hand to citty |
| | `src/cli/normalize-args.ts` | — | Arg preprocessing |
| | `src/commands/main-command.ts` | — | Root command, help, version, quickstart |
| | `src/commands/scan-command.ts` | — | `scan <path>` command |
| | `src/commands/scan-all-command.ts` | — | `scan-all <dir>` command |
| | `src/commands/validate-command.ts` | — | `validate <path>` command |
| | `src/config/configuration-loader.ts` | — | c12 config loading |
| | `src/config/configuration-schema.ts` | — | Zod validation schema |
| | `src/config/default-configuration.ts` | — | Defaults + env var reading |

### ccs-cloner Patterns to Follow

Read these files from ccs-cloner as the template:

- `src/cli.ts` — Custom help preprocessing, normalize args, hand to citty. ~30 lines.
- `src/commands/main-command.ts` — `showHelp()` custom function that bypasses citty's default. Shows commands, flags, presets, env vars, examples in one screen.
- `src/commands/clone-command.ts` — Command definition pattern: `defineCommand({ meta, args, run })`. The `run` function parses args → maps to SDK options → calls SDK → formats output → sets exit code.
- `src/config/configuration-loader.ts` — c12 loader with env/file/CLI precedence.
- `src/config/configuration-schema.ts` — Zod schema that validates the merged config.

### Configuration System

Use c12 for config loading with `SKILL_SCANNER_*` env var prefix:

```
CLI flags > Environment variables > Config file > Defaults
```

Complete env var mapping (AC-13.1 requires every config option to have an env var):

| Env Var | CLI Flag | Default | Notes |
|---|---|---|---|
| `SKILL_SCANNER_POLICY` | `--policy` | `balanced` | Preset name: strict/balanced/permissive |
| `SKILL_SCANNER_POLICY_FILE` | `--policy-file` | — | Path to custom YAML policy |
| `SKILL_SCANNER_CUSTOM_RULES` | `--custom-rules` | — | Path to additional YARA/signature rules |
| `SKILL_SCANNER_FAIL_ON` | `--fail-on` | — | Severity threshold: critical/high/medium/low/info |
| `SKILL_SCANNER_FORMAT` | `--json` / `--sarif` / `--markdown` | human | Output format |
| `SKILL_SCANNER_USE_LLM` | `--use-llm` | `false` | Enable LLM analyzer |
| `SKILL_SCANNER_USE_BEHAVIORAL` | `--use-behavioral` | `false` | Enable behavioral analyzer |
| `SKILL_SCANNER_USE_TRIGGER` | `--use-trigger` | `false` | Enable trigger analyzer |
| `SKILL_SCANNER_USE_VIRUSTOTAL` | `--use-virustotal` | `false` | Enable VirusTotal analyzer |
| `SKILL_SCANNER_LLM_PROVIDER` | `--llm-provider` | — | openai/anthropic/ollama |
| `SKILL_SCANNER_LLM_API_KEY` | `--llm-api-key` | — | API key for LLM provider |
| `SKILL_SCANNER_LLM_MODEL` | `--llm-model` | — | Model name |
| `SKILL_SCANNER_VIRUSTOTAL_API_KEY` | `--virustotal-api-key` | — | VirusTotal API key |
| `SKILL_SCANNER_RECURSIVE` | `--recursive` | `false` | Recursive directory scan |
| `SKILL_SCANNER_CHECK_OVERLAP` | `--check-overlap` | `false` | Cross-skill overlap detection |
| `SKILL_SCANNER_LENIENT` | `--lenient` | `false` | Lenient SKILL.md parsing |
| `SKILL_SCANNER_VERBOSE` | `--verbose` / `-v` | `false` | Verbose output |

### Exit Code Logic

From epic data contracts:

| Command | Exit 0 | Exit 1 | Exit 2 |
|---|---|---|---|
| `scan` | No `--fail-on`, or findings below threshold | Findings at/above `--fail-on` threshold | Scan error |
| `scan-all` | Same as scan, across all skills | Any skill has findings at/above threshold | Scan error |
| `validate` | Valid structure | Invalid structure | — |

### Help Text

**No-args (`skill-scanner-ts`):** Full help — all commands, all flags, all presets, env vars, examples. One invocation, full surface. No pager. Agent reads this once and knows everything.

**`--quickstart`:** Under 1,500 characters. Three things: scan a skill, read output, gate CI.

**`<command> --help`:** Command-specific flags and usage.

### Skeleton → Tests → Implementation

**Skeleton:** CLI entry, command definitions with stubs, config loader with stubs.

**Tests:** Port relevant parts of `test_cli_formats.py` (421), `test_cli_custom_rules.py`. Test command output shapes, exit codes, flag parsing, env var precedence. Test help output contains expected sections.

**Implementation:** Config system first (c12 + zod). Then commands one at a time: scan → scan-all → validate. Then help system. Each command is thin: parse args → build SDK config → call SDK → format output → exit code.

---

## Stage 5C: Parity Validation

### What This Stage Delivers
Validation that the TS port matches the Python original's detection behavior. Shared test fixtures, comparison tooling, and the ported Python test suite running in Vitest.

### Parity Contract (from Epic Section 14)

For a given skill and policy preset, Python and TypeScript produce equivalent findings. Equivalence = same set of `(ruleId, severity, category, filePath, lineNumber)` tuples after:

- Normalizing file paths to relative, forward-slash
- Sorting tuples by `(ruleId, category, filePath ?? "", lineNumber ?? 0)`
- Allowing divergence in: `id`, `snippet`, `analyzer` name, `metadata`, timing, error wording

### Test Fixtures

Copy from Python repo:
- `evals/test_skills/safe/simple-formatter/` → `test/fixtures/skills/parity/safe/simple-formatter/`
- `evals/test_skills/malicious/exfiltrator/` → `test/fixtures/skills/parity/malicious/exfiltrator/`
- `evals/test_skills/malicious/prompt-injection/` → `test/fixtures/skills/parity/malicious/prompt-injection/`
- (any additional malicious fixtures) → `test/fixtures/skills/parity/malicious/*/`

### Comparison Tooling

Build a small parity test utility:

```typescript
function compareScanResults(python: NormalizedTuple[], typescript: NormalizedTuple[]): ParityResult {
  // Sort both, compare element-by-element
  // Report: matches, missing from TS, extra in TS
}
```

Run the Python scanner on the fixture skills, capture output as JSON baseline files. TS parity tests load the baselines and compare against TS scanner output.

### Remaining Test Ports

These test files cover cross-cutting behavior, bug fixes, and edge cases:

| Python Test | Lines | Coverage |
|---|---|---|
| `test_e2e.py` | 325 | End-to-end scan flows |
| `test_bug_fixes.py` | 486 | Regression tests for specific bugs |
| `test_issue_fixes.py` | 444 | More regression tests |
| `test_robustness_features.py` | 589 | Edge cases, error handling |
| `test_cli_tui_api_fixes.py` | 571 | CLI-specific fixes (skip TUI/API parts) |

### Skeleton → Tests → Implementation

**Skeleton:** Parity comparison utility.

**Tests:** Parity tests that load Python baseline JSON + run TS scanner on same fixtures. Plus the remaining bug fix / robustness test ports.

**Implementation:** Fix any divergences found by parity tests. This stage is iterative — run parity, find gaps, fix, repeat.

---

## Quality Gate

Full verify chain:
```
bun run format:check && bun run lint && bun run typecheck && bun run test
```

All tests from all phases must pass. After Stage 5C, the project is feature-complete and parity-validated.

### Final Verification
- `skill-scanner-ts scan test/fixtures/skills/parity/malicious/exfiltrator` produces findings
- `skill-scanner-ts scan test/fixtures/skills/parity/safe/simple-formatter` produces no findings
- `skill-scanner-ts scan --json ...` produces valid JSON matching ScanResult shape
- `skill-scanner-ts` (no args) displays full help
- `skill-scanner-ts --quickstart` displays brief guide under 1,500 chars
- Exit codes match spec for `--fail-on` thresholds
