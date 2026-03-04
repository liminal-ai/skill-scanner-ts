# Phase 1: Foundation

Types, models, errors, skill loader, policy engine, rule system, threat taxonomy, project scaffolding. Everything downstream depends on this phase.

---

## ACs/TCs from Epic

### From Flow 1: SDK Single Skill Scan
- **AC-1.1** — SkillScanner class accepts policy and analyzer config (TC-1.1a, TC-1.1b, TC-1.1c)
- **AC-1.2** — `scanSkill(path)` accepts path, returns ScanResult (TC-1.2a, TC-1.2b, TC-1.2c, TC-1.2d)
- **AC-1.3** — Finding shape: severity, category, title, description, ruleId, location (TC-1.3a, TC-1.3b, TC-1.3c, TC-1.3d)
- **AC-1.4** — ScanResult metadata: analyzers used/failed, duration, analyzability, timestamp (TC-1.4a, TC-1.4b)
- **AC-1.5** — Default scan requires no API keys (TC-1.5a)

### From Flow 2: SDK Content-Only Scan
- **AC-2.1** — Accept skill content as strings (TC-2.1a, TC-2.1b, TC-2.1c)
- **AC-2.2** — Result shape parity with filesystem scan (TC-2.2a)

### From Flow 8: Policy Engine
- **AC-8.1** — Three presets: strict, balanced, permissive (TC-8.1a, TC-8.1b)
- **AC-8.2** — Custom YAML policy with deep merge (TC-8.2a, TC-8.2b)
- **AC-8.3** — Per-rule disable (TC-8.3a)
- **AC-8.4** — Severity overrides per rule (TC-8.4a)
- **AC-8.5** — Custom YARA rules directory (TC-8.5a)
- **AC-8.6** — Custom signature rules directory (TC-8.6a)
- **AC-8.7** — Policy subsections control analyzer behavior (TC-8.7a, TC-8.7b, TC-8.7c)

### Data Contracts (from Epic)
- `SkillScannerConfig`, `ScanSkillOptions`, `ScanDirectoryOptions`, `SkillContent`
- `Finding`, `Severity`, `ThreatCategory`, `ScanResult`, `Report`
- `SkillScannerError`, `SkillLoadError`, `SkillAnalysisError`, `SkillValidationError`, `ConfigurationError`

---

## Stage 1A: Project Setup + Core Types

### What This Stage Delivers
Project scaffolding and all core type definitions. After this stage, every downstream module has types to import. Nothing is implemented — just shapes that compile.

### Project Scaffolding

Follow ccs-cloner patterns exactly:
- `package.json` — `"type": "module"`, `"main"` for SDK, `"bin"` for CLI, dual entry points. Dependencies: `citty`, `c12`, `zod`, `consola`, `pathe`, `yaml`, `gray-matter`, `@litko/yara-x`. Dev: `@biomejs/biome`, `typescript`, `vitest`.
- `tsconfig.json` — Match ccs-cloner: `target: ESNext`, `module: ESNext`, `moduleResolution: bundler`, `strict: true`, full strict flags.
- `biome.json` — Copy from ccs-cloner, adjust globals/overrides.
- `vitest.config.ts` — Standard Vitest setup.
- Scripts: `format`, `format:check`, `lint`, `typecheck`, `test`, `build`, `verify` (all gates chained).

### Directory Structure

```
src/
├── index.ts                     # SDK public exports
├── cli.ts                       # CLI entry (Phase 5)
├── types/
│   ├── models.ts                # Severity, ThreatCategory, Finding, ScanResult, Report, etc.
│   ├── skill.ts                 # SkillManifest, SkillFile, Skill
│   ├── config.ts                # SkillScannerConfig, ScanSkillOptions, etc.
│   └── index.ts                 # Re-exports
├── errors/
│   └── index.ts                 # Error hierarchy
├── core/
│   ├── loader.ts                # SkillLoader
│   ├── validator.ts             # Structural validation
│   ├── scanner.ts               # SkillScanner orchestrator (Phase 4)
│   ├── analyzer-factory.ts      # (Phase 4)
│   ├── analyzability.ts         # Analyzability scoring
│   └── analyzers/
│       ├── base.ts              # BaseAnalyzer interface
│       ├── static.ts            # (Phase 2)
│       └── ...                  # Other analyzers in later phases
├── rules/
│   ├── yara-scanner.ts          # YARA rule loading/scanning
│   ├── patterns.ts              # YAML signature rules
│   └── rule-registry.ts         # Rule management
├── policy/
│   ├── scan-policy.ts           # ScanPolicy + 13 subsection types
│   ├── yara-modes.ts            # YARA mode config
│   └── presets.ts               # Preset loading
├── threats/
│   ├── taxonomy.ts              # AITech taxonomy
│   └── threat-mapping.ts        # ThreatMapping
├── utils/
│   └── file-utils.ts            # File type detection
├── config/
│   └── constants.ts             # Constants
├── data/                        # Copied from upstream (not compiled)
│   ├── packs/core/signatures/   # 9 YAML signature files
│   ├── packs/core/yara/         # 14 YARA rule files
│   ├── prompts/                 # LLM prompt templates
│   ├── default_policy.yaml
│   ├── strict_policy.yaml
│   └── permissive_policy.yaml
├── commands/                    # CLI commands (Phase 5)
└── output/                      # Formatters (Phase 5)
test/
├── fixtures/                    # Shared test fixtures
│   ├── skills/                  # Test skill directories
│   └── data.ts                  # Factory functions
├── types/
│   └── models.test.ts
├── core/
│   └── loader.test.ts
├── policy/
│   └── scan-policy.test.ts
├── rules/
│   ├── patterns.test.ts
│   └── yara-scanner.test.ts
└── threats/
    └── taxonomy.test.ts
```

### Module Mapping

| Python Source | TS Target | Lines | Notes |
|---|---|---|---|
| `core/models.py` | `src/types/models.ts` + `src/types/skill.ts` | 338 | Split: SDK-public types vs internal Skill model |
| `core/exceptions.py` | `src/errors/index.ts` | 78 | Add `ConfigurationError` (from epic, not in Python) |
| `threats/cisco_ai_taxonomy.py` | `src/threats/taxonomy.ts` | 546 | Mostly data, straight port |
| `threats/threats.py` | `src/threats/threat-mapping.ts` | 562 | ThreatMapping class |
| `utils/file_utils.py` | `src/utils/file-utils.ts` | 164 | File type detection by extension |
| `config/config.py` | `src/types/config.ts` | — | Merge into config types |
| `config/constants.py` | `src/config/constants.ts` | — | Constants |

### Library Substitutions
- Python `dataclass` → TypeScript `interface` + Zod schemas for runtime validation where needed
- Python `enum.Enum` → TypeScript string literal unions (as defined in epic data contracts)
- Python `datetime` → ISO 8601 strings (as defined in epic)
- Python `Path` → `string` paths (using `pathe` for cross-platform operations)

### Skeleton → Tests → Implementation

**Skeleton:** Define all interfaces, types, enums, and error classes. `ScanResult.toDict()`, `Report.addScanResult()`, etc. as method stubs throwing `NotImplementedError`. Everything compiles.

**Tests:** Port from `test_models.py` (309 lines), `test_threats.py` (320 lines), `test_taxonomy_validation.py` (358 lines). Tests assert on shapes, enum values, method behavior. Tests run but fail (stubs throw).

**Implementation:** Fill in the stubs. `ScanResult.isSafe`, `ScanResult.maxSeverity`, `Report.addScanResult`, `ThreatMapping` lookups, etc.

---

## Stage 1B: Skill Loader

### What This Stage Delivers
SKILL.md parsing, frontmatter extraction, file discovery, structural validation. After this stage, the system can load a skill directory into the `Skill` model.

### Module Mapping

| Python Source | TS Target | Lines | Notes |
|---|---|---|---|
| `core/loader.py` | `src/core/loader.ts` | 431 | SkillLoader class |
| `core/strict_structure.py` | `src/core/validator.ts` | 401 | Structural validation |

### Library Substitutions
- Python `frontmatter` (python-frontmatter) → `gray-matter` (npm). Same concept: parse YAML frontmatter from markdown. API differs — `gray-matter(content)` returns `{ data, content }`.
- Python `Path.rglob("*")` → Node `fs.readdirSync` recursive or `glob` package.
- Python `re` → JS `RegExp`. Patterns port directly in most cases.

### Skeleton → Tests → Implementation

**Skeleton:** `SkillLoader` class with `loadSkill(path)` and private methods `_parseSkillMd`, `_discoverFiles`, `_extractReferencedFiles` — all throwing `NotImplementedError`. `StructuralValidator` with `validate(path)`.

**Tests:** Port from `test_loader.py` (239 lines), `test_strict_structure.py` (389 lines). Need test fixture skill directories — create minimal ones under `test/fixtures/skills/`.

**Implementation:** Follow Python loader closely. The `_parseSkillMd` method is the most complex — frontmatter parsing with lenient mode fallback. `_discoverFiles` is filesystem traversal. `_extractReferencedFiles` is regex matching on markdown content.

### Test Fixtures Needed
- `test/fixtures/skills/valid-skill/SKILL.md` — Well-formed skill
- `test/fixtures/skills/malformed-skill/SKILL.md` — Bad frontmatter
- `test/fixtures/skills/no-skill-md/` — Directory without SKILL.md
- `test/fixtures/skills/with-scripts/` — Skill with .py and .sh files

---

## Stage 1C: Policy Engine + Rule System

### What This Stage Delivers
Policy loading (presets, custom YAML, deep merge), YARA rule compilation and scanning, YAML signature rule loading and matching, rule registry, base analyzer interface. After this stage, the system can load policies and match rules against content.

### Module Mapping

| Python Source | TS Target | Lines | Notes |
|---|---|---|---|
| `core/scan_policy.py` | `src/policy/scan-policy.ts` | 781 | ScanPolicy + 13 subsection dataclasses |
| `core/rules/patterns.py` | `src/rules/patterns.ts` | 230 | SecurityRule, RuleLoader |
| `core/rules/yara_scanner.py` | `src/rules/yara-scanner.ts` | 262 | YaraScanner via `@litko/yara-x` |
| `core/rule_registry.py` | `src/rules/rule-registry.ts` | 355 | Rule management |
| `config/yara_modes.py` | `src/policy/yara-modes.ts` | 278 | YARA mode config |
| `core/analyzers/base.py` | `src/core/analyzers/base.ts` | 60 | BaseAnalyzer abstract class |

### Library Substitutions
- Python `yara_x` → `@litko/yara-x`. API mapping:
  - `yara_x.Compiler()` → `yaraX.Compiler()` or equivalent
  - `compiler.new_namespace(ns)` → check `@litko/yara-x` API
  - `compiler.add_source(src)` → check API
  - `compiler.build()` → returns compiled rules
  - `rules.scan(bytes)` → scan buffer
  - The research confirmed core syntax compatibility. First task in this stage: validate `@litko/yara-x` can load the upstream `.yara` files.
- Python `yaml.safe_load` → `yaml` npm package (`import yaml from 'yaml'`)
- Python `re.compile` → `new RegExp()`. Most patterns port directly. Watch for Python-specific regex features (lookbehind support varies).
- Python `dataclass` for policy subsections → TypeScript interfaces + factory functions

### Data Files
Copy these from `skill-scanner/skill_scanner/data/` into `src/data/`:
- `packs/core/signatures/*.yaml` (9 files)
- `packs/core/yara/*.yara` (14 files)
- `packs/core/pack.yaml`
- `prompts/*.md` + `*.json` (6 files)
- `default_policy.yaml`, `strict_policy.yaml`, `permissive_policy.yaml`

These files are language-agnostic and copy without modification. They represent the bulk of upstream updates.

### Skeleton → Tests → Implementation

**Skeleton:** `ScanPolicy` class with `static default()`, `static fromPreset(name)`, `static fromYaml(path)`, `toYaml(path)` — all stubs. 13 subsection interfaces (HiddenFilePolicy, PipelinePolicy, RuleScopingPolicy, etc.). `SecurityRule` class with `matchesFileType()`, `scanContent()` — stubs. `YaraScanner` with `scanContent()`, `scanFile()` — stubs. `BaseAnalyzer` abstract class with `analyze(skill)`.

**Tests:** Port from `test_scan_policy.py` (474), `test_rule_registry.py` (550), `test_yara_true_positives.py` (402), `test_policy_knobs.py` (501), `test_taxonomy_customization.py` (358). The YARA true positives test is critical — it validates that upstream `.yara` files load and match correctly via `@litko/yara-x`.

**Implementation:** Policy loading is the most complex piece — YAML parsing with deep merge. The `_deep_merge` function in Python's `scan_policy.py` needs careful porting. YARA scanner implementation is the highest-risk item — first confirm `@litko/yara-x` API works, then port. SecurityRule pattern matching is straightforward regex.

### YARA Validation Gate
Before proceeding past this stage, confirm:
1. `@litko/yara-x` installs cleanly in the project
2. All 14 upstream `.yara` files compile without error
3. A known malicious pattern is matched correctly
4. A clean file produces no matches

If `@litko/yara-x` fails, fallback options in priority order:
1. Shell out to `yr` CLI binary
2. Port YARA rules to regex-based SecurityRule format
3. Use `@nicolo-ribaudo/yara-wasm` (if it exists and works)

---

## Quality Gate

Each stage must pass before proceeding to the next:

```
bun run format:check && bun run lint && bun run typecheck && bun run test
```

- After skeleton: `format + lint + typecheck` pass (no tests yet)
- After tests: `format + lint + typecheck` pass, tests run but fail (NotImplementedError)
- After implementation: full gate passes, all tests green
