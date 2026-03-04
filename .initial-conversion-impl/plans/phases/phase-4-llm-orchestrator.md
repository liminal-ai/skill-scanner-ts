# Phase 4: LLM Analyzer + Scanner Orchestrator

LLM-as-a-Judge analyzer, meta-analyzer, and the SkillScanner orchestrator that wires everything together. Two-phase execution, enrichment pipeline, deduplication, content-only path, directory scan, cross-skill analysis, report aggregation. Depends on Phases 1-3.

---

## ACs/TCs from Epic

### From Flow 7: LLM-as-a-Judge
- **AC-7.1** — Anti-injection prompt building (TC-7.1a, TC-7.1b)
- **AC-7.2** — Structured response parsing (TC-7.2a, TC-7.2b)
- **AC-7.3** — Budget gating (TC-7.3a)
- **AC-7.4** — Consensus mode (TC-7.4a, TC-7.4b)
- **AC-7.5** — Meta-analyzer cross-engine correlation (TC-7.5a)
- **AC-7.6** — Multiple LLM providers (TC-7.6a, TC-7.6b, TC-7.6c)

### From Flow 1: SDK Orchestration
- **AC-1.7** — LLM enrichment from static phase (TC-1.7a)

### From Flow 3: Directory Scan
- **AC-3.1** — Directory discovery and scan (TC-3.1a, TC-3.1b, TC-3.1c, TC-3.1d)
- **AC-3.2** — Cross-skill analysis (TC-3.2a, TC-3.2b)
- **AC-3.3** — Aggregated report (TC-3.3a, TC-3.3b)

---

## Stage 4A: LLM Analyzer

### What This Stage Delivers
Prompt building with anti-injection protections, LLM response parsing, provider integration via Vercel AI SDK, consensus mode, budget gating. After this stage, the LLM analyzer can send skills to an LLM and get structured findings back.

### Module Mapping

| Python Source | TS Target | Lines | Notes |
|---|---|---|---|
| `core/analyzers/llm_prompt_builder.py` | `src/core/analyzers/llm/prompt-builder.ts` | 380 | Prompt construction |
| `core/analyzers/llm_response_parser.py` | `src/core/analyzers/llm/response-parser.ts` | 83 | JSON response parsing |
| `core/analyzers/llm_request_handler.py` | `src/core/analyzers/llm/request-handler.ts` | 338 | API calls, retries |
| `core/analyzers/llm_provider_config.py` | `src/core/analyzers/llm/provider-config.ts` | 272 | **Rewrite** — replace LiteLLM with Vercel AI SDK |
| `core/analyzers/llm_analyzer.py` | `src/core/analyzers/llm/analyzer.ts` | 707 | Main LLM analyzer |
| `data/prompts/*.md` + `*.json` | `src/data/prompts/` | — | Already copied in Phase 1 |

### Library Substitution: LiteLLM → Vercel AI SDK

This is the biggest divergence from the Python code. Python uses LiteLLM for 100+ provider abstraction. In TS, use Vercel AI SDK v6:

```typescript
import { generateText, Output } from "ai";
import { openai } from "@ai-sdk/openai";
import { anthropic } from "@ai-sdk/anthropic";
import { createOllama } from "ollama-ai-provider-v2";
```

Key API mapping:
- Python `litellm.completion(model, messages)` → `generateText({ model, prompt, output: Output.object({ schema }) })`
- **Note:** `generateObject()` is deprecated in AI SDK v6. Use `generateText` with `Output.object()` instead — same structured output, unified API that also supports tool calling in the same loop.
- Provider switching is model string: `openai("gpt-4o")`, `anthropic("claude-sonnet-4-20250514")`, `createOllama()("llama3")`.

The `provider-config.ts` module maps `SkillScannerConfig.llmProvider` + `llmModel` to the appropriate AI SDK model instance.

### Prompt Builder Notes

The Python prompt builder uses randomized delimiters and untrusted content markers. Read `llm_prompt_builder.py` carefully — the anti-injection patterns are security-critical and must be ported exactly. The prompt templates in `data/prompts/` are loaded and interpolated at runtime.

### Skeleton → Tests → Implementation

**Skeleton:** LLM sub-module structure. `PromptBuilder` with `buildPrompt(skill, enrichment)` stub. `ResponseParser` with `parse(response)` stub. `RequestHandler` with `send(prompt, config)` stub. `LLMAnalyzer extends BaseAnalyzer` with `analyze(skill)` stub. `ProviderConfig` with `getModel(config)` stub.

**Tests:** Port from `test_llm_analyzer.py` (773 lines), `test_llm_request_handler.py`. Mock the AI SDK calls — tests should not make real LLM requests. Test prompt building (verify delimiters, untrusted markers), response parsing (valid JSON, malformed JSON, empty response), budget gating (oversized content), consensus (majority agreement).

**Implementation:** Port prompt builder and response parser first (deterministic, no network). Then provider config (thin adapter). Then request handler (with mocked AI SDK). Then the analyzer orchestration (consensus, budget, error handling).

---

## Stage 4B: Meta + Cross-Skill + Cloud Analyzers

### What This Stage Delivers
Meta-analyzer for cross-engine finding correlation, cross-skill analysis for multi-skill attack patterns, and the optional cloud analyzers (VirusTotal, AI Defense).

### Module Mapping

| Python Source | TS Target | Lines | Notes |
|---|---|---|---|
| `core/analyzers/meta_analyzer.py` | `src/core/analyzers/meta.ts` | 1,101 | Largest analyzer — correlation, dedup, prioritization |
| `core/analyzers/cross_skill_scanner.py` | `src/core/analyzers/cross-skill.ts` | 490 | Description overlap, complementary patterns |
| `core/analyzers/virustotal_analyzer.py` | `src/core/analyzers/virustotal.ts` | 463 | Hash/upload checks |
| `core/analyzers/aidefense_analyzer.py` | `src/core/analyzers/aidefense.ts` | 881 | Cisco cloud API (optional) |
| `core/analyzers/behavioral/alignment/*` | `src/core/analyzers/alignment/*` | ~1,500 | LLM alignment sub-system |

### Meta-Analyzer Notes

The meta-analyzer at 1,101 lines is the second-largest file. It does:
1. Cross-engine correlation (same file flagged by static + LLM)
2. False positive filtering
3. Finding prioritization
4. Attack pattern grouping
5. Deduplication across analyzers

Read `meta_analyzer.py` to understand the correlation logic before porting. It depends on findings from multiple analyzers, so it runs after all others.

### Cross-Skill Scanner Notes

Jaccard similarity for description overlap detection. Complementary pattern detection (collector in skill A + exfiltrator in skill B). Read `cross_skill_scanner.py` — the Jaccard implementation and the complementary pattern lists are the key logic.

### Skeleton → Tests → Implementation

**Skeleton:** All analyzer classes extending BaseAnalyzer with stubs.

**Tests:** Port from `test_meta_analyzer.py` (583), `test_cross_skill_scanner.py` (264), `test_virustotal_analyzer.py` (267). Mock HTTP calls for VirusTotal/AI Defense.

**Implementation:** Meta-analyzer is the most complex — port the correlation logic carefully. Cross-skill is algorithmic (Jaccard, pattern matching). VirusTotal/AI Defense are HTTP client wrappers — straightforward with `fetch()`.

---

## Stage 4C: Scanner Orchestrator

### What This Stage Delivers
The `SkillScanner` class — the main SDK entry point. Two-phase execution, enrichment pipeline, analyzer factory, deduplication, content-only path, directory scan, report aggregation. After this stage, the full SDK works.

### Module Mapping

| Python Source | TS Target | Lines | Notes |
|---|---|---|---|
| `core/scanner.py` | `src/core/scanner.ts` | 923 | Main orchestrator |
| `core/analyzer_factory.py` | `src/core/analyzer-factory.ts` | ~200 | Analyzer construction |

### Two-Phase Execution

Read `scanner.py` for the execution flow:

1. Load skill (via SkillLoader from Phase 1)
2. Build analyzer list (via AnalyzerFactory)
3. **Phase 1:** Run non-LLM analyzers (static, pipeline, behavioral, trigger, bytecode)
4. Collect enrichment context: unreferenced scripts, magic mismatches, high-severity findings
5. **Phase 2:** Run LLM analyzers with enrichment context
6. Run meta-analyzer across all findings
7. Deduplicate findings, apply severity overrides from policy
8. Compute analyzability score
9. Build ScanResult

For directory scan: discover skill subdirectories, scan each, run cross-skill analysis, build Report.

For content-only: construct a virtual Skill from content strings, skip filesystem-dependent analyzers.

### Skeleton → Tests → Implementation

**Skeleton:** `SkillScanner` class with `scanSkill(pathOrContent)`, `scanDirectory(path)` stubs. `AnalyzerFactory` with `buildCoreAnalyzers(config)`, `buildOptionalAnalyzers(config)` stubs.

**Tests:** Port from `test_scanner.py` (638), `test_integration.py` (262), `test_policy_integration.py` (549), `test_static_policy_integration.py` (226). These are integration-level tests — they exercise the full pipeline. Mock LLM/network calls but use real analyzers.

**Implementation:** Wire everything together. The scanner is mostly orchestration — calling analyzers in order, collecting results, deduplicating. The complexity is in the enrichment pipeline and the content-only branching.

---

## Quality Gate

```
bun run format:check && bun run lint && bun run typecheck && bun run test
```

All Phase 1-3 tests must remain green. After Stage 4C, the full SDK is functional — `SkillScanner.scanSkill()` works end-to-end.
