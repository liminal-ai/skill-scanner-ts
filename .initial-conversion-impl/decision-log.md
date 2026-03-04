# Decision Log

## D-001: Test framework — Vitest
Vitest over bun test. Richer mocking APIs, runs on bun and node, better ecosystem support for large test suites.

## D-002: YARA engine — @litko/yara-x
Native Node bindings to YARA-X Rust engine. Confirmed upstream .yar files use core syntax only.

## D-003: AST parsing — tree-sitter
tree-sitter + tree-sitter-python + tree-sitter-bash. Replaces Python's ast.parse(). CST-based, error-tolerant.

## D-004: LLM abstraction — Vercel AI SDK v5+
generateObject() with Zod schemas. Replaces LiteLLM. Covers OpenAI, Anthropic, Ollama.

## D-005: Parity contract — strict identical tuple sets
(ruleId, severity, category, filePath, lineNumber) must match exactly. Extra or missing findings are both parity gaps.

## D-006: Zod v4
Breaking changes from v3. Do not port Zod v3 patterns from ccs-cloner.

## D-007: web-tree-sitter (WASM) instead of native tree-sitter
Native `tree-sitter` npm (v0.25.0) is effectively abandoned — Node 23 C++20 fix merged on GitHub but never published to npm. Use `web-tree-sitter` (v0.26.6, WASM-based) instead. Confirmed working in Bun. Grammar .wasm files ship with `tree-sitter-python` and `tree-sitter-bash` npm packages. Key differences from native: async init (`await Parser.init()`), async grammar loading (`Language.load()`), manual memory cleanup (`tree.delete()`). Parsing/query APIs are identical. Performance difference negligible for single-file parsing.

## D-008: All dependencies installed at scaffold time
All deps are in the initial package.json — no deferred installation. @litko/yara-x ships prebuilt NAPI-RS binaries (no compilation). Vercel AI SDK is pure JS. web-tree-sitter is WASM. Grammar packages have blocked native postinstalls (irrelevant — we only use the .wasm files).

## D-009: ollama-ai-provider-v2 (not v1)
The original `ollama-ai-provider` is abandoned (last release Jan 2025), pinned to AI SDK v4 provider interfaces, and declares only Zod v3 as peer dep. Replaced with `ollama-ai-provider-v2` (v3.3.1) which supports AI SDK v6 and Zod v4 natively. This is the package the official AI SDK docs now recommend.

## D-010: confusables for homoglyph detection
`unicode-confusables` (v0.1.1) was dead — both versions published same day in 2020, stale Unicode data. Replaced with `confusables` (v1.1.1) — 168 lines, has `isConfusable`/`isDangerous` APIs matching the Python `confusable-homoglyphs` usage pattern. Last updated 2022 but Unicode confusables data is stable. If we outgrow it, vendor the data table (~100 lines).

## D-011: gray-matter — keep for now, watch item
Abandoned since 2021, uses outdated js-yaml v3. An `@11ty/gray-matter` fork exists but has low adoption (~1,600/week vs 4M/week). Our usage is narrow (parse SKILL.md frontmatter once). Keep for now, swap to the 11ty fork if js-yaml v3 causes issues.

## D-012: No pdf-parse — inline byte scanning instead
Dropped `pdf-parse`. The Python code uses `pdfid` which just scans for `/JavaScript`, `/JS`, `/OpenAction`, `/AA`, `/Launch` markers in raw PDF bytes — no actual PDF parsing. This is `Buffer.indexOf()` on a few patterns (~15 lines). The `pdf-parse` v2 package had a sketchy maintenance history (author abandoned v1 for 6 years, v2 rewrite has open bugs). Not worth the dependency for byte pattern matching.

## D-013: Biome 2.4.4 config schema
Biome 2.4.4 removed `organizeImports` top-level key (now `assist.actions.source.organizeImports`) and `files.ignore` (now `files.includes` with negation patterns). Upstream data files in src/data/ excluded via `!src/data/**`.

## D-014: YARA loader uses `create().addRuleFile(...)` (no namespace compiler API)
`@litko/yara-x` does not expose Python-style compiler namespaces (`new_namespace`/`add_source`/`build`) in its JS API. The TS port compiles core rules by creating a scanner with `create()` and loading each `.yara` file via `addRuleFile(...)`, then scanning with `scan(Buffer)`. This preserves rule behavior and passes the full true-positive/false-positive parity suite while keeping implementation aligned to available library primitives.

## D-015: BaseAnalyzer defaults to ScanPolicy.default()
Updated `BaseAnalyzer` so the `policy` constructor argument is optional and defaults to `ScanPolicy.default()`, matching Python behavior (`policy or ScanPolicy.default()`). This keeps analyzer constructors parity-friendly and avoids repetitive policy fallback logic in each analyzer implementation.

## D-016: RuleLoader compiles Python-style inline regex flags (`(?i)`) into JS flags
Python signature YAML uses inline flag prefixes (for example `(?i)` in `DATA_EXFIL_HTTP_POST`). JS `RegExp` does not support those prefixes directly, so rule compilation now strips the inline prefix and maps it to JS flags before compiling. Multi-line full-content scanning also preserves original regex flags when adding global matching. This restores parity for case-insensitive signature rules without changing rule data files.

## D-017: Stage 2B extractor tests use in-repo ZIP/TAR fixture builders (no external archive CLI dependencies)
Added `test/helpers/archive-builders.ts` with minimal ZIP (store/deflate, symlink attrs) and TAR/TAR.GZ builders for Red tests. This avoids relying on platform tools like `zip`/`tar` binaries during Vitest runs and keeps archive fixtures deterministic across environments. Alternative considered: shelling out to system tools, rejected due portability and CI variability risk.

## D-018: ContentExtractor uses synchronous in-process ZIP/TAR parsing
Implemented archive extraction with a custom ZIP central-directory parser and TAR block parser in `content-extractor.ts` to preserve the existing synchronous analyzer API and avoid introducing additional async/decompression dependencies. This supports Stage 2B parity/test needs (ZIP store/deflate, TAR, TAR.GZ, traversal/symlink checks, nested extraction, Office entry scans). Alternatives considered: async `tar`/stream-based extraction or adding a ZIP library; both were rejected for now because they would require API shape changes or extra dependency surface during the core parity port.

## D-019: Homoglyph detection uses `confusables.remove()` normalization + context filters
The installed `confusables` package in this repo does not provide the `isConfusable`/`isDangerous` API assumed earlier in D-010. For Stage 2B, homoglyph detection is implemented by comparing each code-like non-ASCII line with `remove()`-normalized output, then applying policy-driven guards (`min_dangerous_lines`) plus math/docstring/string-literal context filters to reduce false positives. Alternative considered: introducing a new confusable-detection dependency, rejected to avoid dependency churn mid-phase.

## D-020: Static analyzer now applies known-test credential suppression pre-dedupe
Added static post-filtering for `hardcoded_secrets` findings whose snippets match `policy.credentials.known_test_values` before severity overrides and deduplication. This mirrors Python static analyzer behavior and prevents placeholder/test credentials from surfacing as real secret findings. Alternative considered: leave suppression to signature quality tuning only, rejected because Python already enforces explicit post-filtering.

## D-021: Pipeline execution-step parsing uses lightweight in-module shell tokenization (no new dependency)
For Stage 2C `PipelineAnalyzer._isExecutionStep`, implemented shell-like token splitting with a regex tokenizer + wrapper-prefix stripping (`sudo`, `env`, `time`, etc.) instead of adding a JS shlex dependency. This keeps parity with Python behavior needed by the compound fetch/execute tests while avoiding dependency expansion mid-phase. Alternative considered: introducing a full shell parser library, rejected due unnecessary dependency surface for the current parity scope.

## D-022: Stage 3 parser/context APIs are async-first around web-tree-sitter initialization
Stage 3A skeleton uses async method signatures for parser setup and parsing entry points (`TreeSitterSetup.initialize/loadLanguage/createParser`, `PythonParser.parse`, `ContextExtractor.extractContext/extractFunctionContexts`) so we can model `web-tree-sitter`'s required async startup and WASM grammar loading without later API churn. Alternative considered: preserving purely synchronous parser interfaces and hiding async setup internally, rejected because it would require unsafe global side effects or blocking patterns that are brittle in Bun/ESM.

## D-023: Stage 3A parser treats any tree-sitter syntax-error tree as parse failure
`PythonParser.parse()` now returns `false` whenever tree-sitter produces a tree whose root has errors (`rootNode.hasError`), instead of trying to salvage partial CST output. This preserves Python parity with `ast.parse()` semantics used by downstream analyzer code paths (parseable script required before context extraction). Alternative considered: best-effort extraction from error-tolerant trees, rejected for Stage 3 parity because it would diverge from Python behavior and make parse-failure tests nondeterministic.

## D-024: Stage 3B introduces a shared analysis IR module as the contract between parser output and dataflow/interprocedural layers
Added `src/analysis/ir.ts` with explicit types (`FunctionContext`, `CallSite`, `DataFlowNode`, taint labels, source ranges, flow operations) and wired Stage 3B skeleton modules to this contract. This replaces Python's implicit `ast`-node coupling with typed TS interfaces so dataflow/taint/interprocedural ports can evolve independently from tree-sitter node traversal details. Alternative considered: passing raw parser/CST nodes directly through all Stage 3B modules, rejected because it would tightly couple every analyzer layer to tree-sitter-specific node shape and make parity-driven tests brittle.

## D-025: Stage 3B call-graph extraction is line/regex-based with late import resolution
Implemented `CallGraphAnalyzer` using deterministic line/regex parsing for function defs, imports, and in-function call sites rather than adding another AST walk layer. Import resolution is recomputed in `buildCallGraph()` (after all `addFile()` calls) so cross-file links are not sensitive to file-add order. Alternative considered: re-parsing each file with tree-sitter for full interprocedural extraction, rejected for Stage 3B scope because the current Red/Green coverage needs lighter-weight call-edge extraction and order-independent import mapping first.

## D-026: Stage 3C behavioral analyzer remains synchronous with internal Python-context heuristics
`BaseAnalyzer` contract is synchronous (`analyze(skill): Finding[]`) while Stage 3A parser/context APIs are async-first (`web-tree-sitter` init/WASM load). For Stage 3C we implemented `BehavioralAnalyzer` as a synchronous orchestrator using internal regex/line-based Python context extraction, plus existing synchronous bash taint and cross-file correlation modules, to preserve analyzer interface stability and keep full verify green. Alternative considered: making analyzer APIs async or adding blocking async bridges for tree-sitter calls; rejected for this phase to avoid cross-cutting API churn and brittle runtime behavior.

## D-027: Stage 4A structured output uses AI SDK `Output.object` with `jsonSchema(...)` wrapper for runtime JSON schema files
LLM response schema is loaded from `src/data/prompts/llm_response_schema.json`, then runtime AITech enums are injected from taxonomy before request-time use. AI SDK v6 `Output.object()` expects a `FlexibleSchema`, so raw JSON schema objects are wrapped via `jsonSchema(...)` rather than converting to static Zod definitions. This preserves Python-style data-driven schema loading while staying on the v6 structured-output path. Alternative considered: rewriting schema as hardcoded Zod, rejected because it would duplicate/fragment the prompt data contract and complicate runtime taxonomy overrides.

## D-028: Stage 4B meta analyzer keeps sync-safe fallback for `analyzeWithFindings` until async LLM path is fully ported
Implemented `MetaAnalysisResult` conversions, context-budgeting, JSON parsing helpers, and `applyMetaAnalysisToResults` now, but left `MetaAnalyzer.analyzeWithFindings()` on a deterministic preservation fallback (returns original findings as validated with `risk_level: UNKNOWN`) and `_makeLlmRequest()` explicitly unimplemented. This keeps current Stage 4B suites and full verify green without introducing a partial/fragile async LLM orchestration path mid-slice. Alternative considered: porting full meta async request/retry/follow-up flow in this turn, rejected to avoid mixing large unfinished network/provider behavior into the same green step.

## D-029: Stage 4B meta analyzer now uses direct AI SDK `generateText` + ProviderConfig model adapter for async request flow
Completed `MetaAnalyzer` runtime path (`analyzeWithFindings`, `_makeLlmRequest`, `_coverRemainingFindings`) with two-pass classification and retry/backoff semantics while preserving parser fallback behavior. Requests are issued via AI SDK `generateText` using `ProviderConfig.getModel(...)` so meta provider routing stays aligned with the Stage 4A adapter without introducing a second request-handler abstraction layer. Alternative considered: reusing `LLMRequestHandler` directly; rejected here to keep meta prompt/response semantics and retry criteria tightly scoped to the Python meta-analyzer behavior.

## D-030: Stage 4B cloud analyzer sync entrypoints remain fire-and-return wrappers until orchestrator async wiring lands
`AIDefenseAnalyzer.analyze()` is implemented as a sync-compatible wrapper (`void analyzeAsync(skill); return []`) even though real cloud work runs in `analyzeAsync()`. This mirrors current TS LLM/meta analyzer patterns and avoids cross-cutting analyzer-interface changes before Stage 4C orchestrator wiring is ported. Alternative considered: changing `analyze()` to return a Promise directly for cloud analyzers; rejected for now to avoid mixed callsite behavior before scanner orchestration is fully migrated.

## D-031: AlignmentLLMClient treats empty API keys as missing for non-Bedrock models
Updated `AlignmentLLMClient` constructor validation to reject empty/whitespace API keys (not just `null`) unless the model is Bedrock, matching Python's truthiness check (`if not self._api_key and not bedrock`). This closes a parity gap where `SKILL_SCANNER_LLM_API_KEY=""` previously bypassed validation in TS. Alternative considered: allowing empty strings and relying on provider-side auth errors, rejected because Python fails fast at initialization.

## D-032: Stage 4C scanner/factory skeleton is async-first with Python-parity snake_case wrappers
`src/core/scanner.ts` and `src/core/analyzer-factory.ts` were scaffolded with async-oriented public scan entry points (`scanSkill`, `scanDirectory`) and full snake_case aliases (`scan_skill`, `scan_directory`, `build_core_analyzers`, etc.) while orchestration internals remain explicit `new Error("Not implemented")` stubs for the Red phase. This keeps compatibility with existing async analyzer implementations (`analyzeAsync` paths for LLM/meta/cloud) and reduces churn when porting Python tests that reference snake_case helper names. Alternative considered: keeping scanner APIs synchronous in skeleton and adding async methods later, rejected to avoid API churn during Stage 4C implementation.

## D-033: Stage 4C scanner orchestrator dispatches analyzers through async-first runtime hooks while preserving BaseAnalyzer sync compatibility
Implemented scanner execution to prefer analyzer-specific async hooks when present (`analyzeAsync` for LLM/cloud analyzers, `analyzeWithFindings` for meta analyzer) and fall back to the existing `analyze()` contract for sync analyzers. This closes the known gap where some TS analyzers intentionally expose sync wrappers that return `[]` while real work is async. Alternative considered: making `BaseAnalyzer.analyze` fully async and refactoring all analyzers/callers, rejected for Phase 4 to avoid a cross-phase API break and unnecessary churn in stable analyzers/tests.

## D-034: Stage 5A table formatter uses an internal renderer (no new tabulation dependency)
Python `TableReporter` relies on `tabulate`, but the TS port now uses a small in-module table renderer supporting `grid`, `simple`, and `plain` styles. This keeps Stage 5A formatter behavior testable without adding a new package and aligns with the project constraint to avoid dependency changes unless explicitly required by the phase doc. Alternative considered: adding a Node table-formatting library for closer API parity with Python `tabulate`, rejected to keep dependency surface stable in Phase 5.

## D-035: Stage 5B CLI config uses strict per-field env parsing with merged precedence and command-level formatter dispatch
Implemented config resolution as `defaults < c12 file < SKILL_SCANNER_* env < CLI args` with explicit enum/boolean parsing for each env var (invalid env values are ignored rather than crashing). Command handlers (`scan`, `scan-all`, `validate`) then map resolved config into SDK calls and formatter selection (`human/json/sarif/markdown`) plus fail-threshold exit semantics. Alternative considered: loosely merging raw env/file objects and validating only at command edges, rejected because early strict parsing provides deterministic precedence behavior and simpler failure modes for CLI tests.

## D-036: Stage 5C parity comparison uses normalized tuple multisets with explicit path canonicalization
Added `src/parity/compare-scan-results.ts` as the parity contract utility: findings are reduced to `(ruleId, severity, category, filePath, lineNumber)` tuples, file paths are canonicalized to relative forward-slash form, tuples are sorted by the contract keys, and parity is evaluated via multiset diff (`matches`, `missingFromTypescript`, `extraInTypescript`). This keeps parity checks deterministic and robust to ordering differences while preserving strict tuple equivalence. Alternative considered: plain set comparison (loses duplicate-count information) or direct JSON object diffing (too noisy on non-contract fields like IDs/metadata/snippets); both were rejected.

## D-037: Stage 5C meta-analyzer misuse signaling uses explicit console warnings while keeping backward-compatible return paths
To match Python issue-fix behavior, `MetaAnalyzer.analyze()` now warns when called directly and still returns `[]`, and `SkillScanner` warns when `meta_analyzer` is injected directly in the analyzer list. This preserves existing sync analyzer interfaces and avoids hard failures while surfacing configuration misuse that would otherwise be silent. Alternative considered: throwing runtime errors for direct meta analyzer usage, rejected because it would break backward compatibility and diverge from Python's warning-only fix.
