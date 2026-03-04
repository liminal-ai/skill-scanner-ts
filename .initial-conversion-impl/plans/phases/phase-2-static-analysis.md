# Phase 2: Core Analyzers — Static + Pipeline

Static analyzer (all detection heuristics) and pipeline analyzer (shell taint). These are the default analyzers — no API keys, highest value. Depends on Phase 1 foundation.

---

## ACs/TCs from Epic

### From Flow 4: Static Analysis
- **AC-4.1** — YARA rules loaded and applied (TC-4.1a, TC-4.1b, TC-4.1c)
- **AC-4.2** — YAML signature rules loaded and applied (TC-4.2a, TC-4.2b)
- **AC-4.3** — SKILL.md manifest validation (TC-4.3a, TC-4.3b, TC-4.3c)
- **AC-4.4** — Binary file detection (TC-4.4a)
- **AC-4.5** — Hidden file detection (TC-4.5a, TC-4.5b)
- **AC-4.6** — File magic mismatch detection (TC-4.6a)
- **AC-4.7** — Homoglyph attack detection (TC-4.7a)
- **AC-4.8** — Recursive reference scanning (TC-4.8a)
- **AC-4.9** — PDF/Office macro detection (TC-4.9a)
- **AC-4.10** — Bytecode integrity verification (TC-4.10a)

### From Flow 1: SDK (wired in this phase)
- **AC-1.6** — Optional analyzers are opt-in (TC-1.6a, TC-1.6b)
- **AC-1.8** — Post-processing deduplication and severity overrides (TC-1.8a, TC-1.8b)

### From Flow 2: Content-Only (content-mode for static)
- **AC-2.3** — Content-mode analyzer applicability (TC-2.3a, TC-2.3b, TC-2.3c)

### From Flow 5: Behavioral Analysis (pipeline-specific ACs — owned here, not Phase 3)
- **AC-5.4** — Bash-specific taint tracking (TC-5.4a) — curl|bash, pipe chain detection
- **AC-5.6** — Pipeline taint analysis (TC-5.6a) — base64|sh, obfuscated execution

> **Traceability note:** The epic groups AC-5.4 and AC-5.6 under Flow 5 (Behavioral Analysis), but the implementation lives in the pipeline analyzer which is a core (no-API-key) analyzer. Phase 3's behavioral analyzer _reuses_ the bash taint tracker but does not own these ACs.

---

## Stage 2A: Static Analyzer Core

### What This Stage Delivers
The main static analyzer — YARA matching, signature matching, manifest validation, hidden file detection, binary detection. The highest-value detection layer.

### Module Mapping

| Python Source | TS Target | Lines | Notes |
|---|---|---|---|
| `core/analyzers/static.py` | `src/core/analyzers/static.ts` | 2,234 | The big one. Consider splitting into sub-modules. |
| `data/packs/core/python/_helpers.py` | `src/checks/helpers.ts` | 85 | Shared check helpers |
| `data/packs/core/python/manifest_checks.py` | `src/checks/manifest.ts` | 144 | Manifest validation |
| `data/packs/core/python/hidden_file_checks.py` | `src/checks/hidden-files.ts` | 113 | Hidden file detection |
| `data/packs/core/python/binary_file_checks.py` | `src/checks/binary-files.ts` | 119 | Binary detection |
| `data/packs/core/python/file_inventory_checks.py` | `src/checks/file-inventory.ts` | 128 | File count/size checks |

### Decomposing static.py

The Python `static.py` is 2,234 lines — a god file. In TS, split by responsibility:

```
src/core/analyzers/
├── static.ts              # StaticAnalyzer class — orchestrates checks, calls sub-modules
├── static/
│   ├── yara-matching.ts   # YARA rule application logic (uses rules/yara-scanner.ts)
│   ├── signature-matching.ts  # Signature rule application
│   ├── reference-scanner.ts   # Recursive reference scanning
│   └── deduplication.ts   # Finding dedup + severity override
```

The static analyzer calls check pack functions + runs YARA/signature matching + deduplicates. Read `static.py` to understand the `analyze()` method flow, then port the orchestration into the split structure.

### Skeleton → Tests → Implementation

**Skeleton:** `StaticAnalyzer extends BaseAnalyzer` with `analyze(skill)` stub. Check pack functions with stubs. Deduplication module with stubs.

**Tests:** Port from `test_new_detections.py` (1,075 lines — largest test file, covers most static detection), `test_hidden_files.py`, `test_markdown_code_blocks.py` (340). Create test fixtures with known-bad patterns that trigger YARA/signature rules.

**Implementation:** Wire the check packs into the static analyzer's `analyze()` method. Each check pack is a function `(skill, policy) → Finding[]`. The orchestrator calls them all, runs YARA + signatures, then deduplicates.

---

## Stage 2B: File Analysis + Remaining Check Packs

### What This Stage Delivers
File magic detection, content extraction, bytecode verification, and the remaining check packs. Completes the static analysis layer.

### Module Mapping

| Python Source | TS Target | Lines | Notes |
|---|---|---|---|
| `core/file_magic.py` | `src/utils/file-magic.ts` | 623 | File type detection via magic bytes |
| `core/extractors/content_extractor.py` | `src/core/extractors/content-extractor.ts` | 525 | Archive extraction |
| `core/analyzers/bytecode_analyzer.py` | `src/core/analyzers/bytecode.ts` | 281 | .pyc verification |
| `core/analyzability.py` | `src/core/analyzability.ts` | ~200 | Analyzability scoring |
| `data/packs/core/python/asset_checks.py` | `src/checks/assets.ts` | 104 | |
| `data/packs/core/python/archive_checks.py` | `src/checks/archives.ts` | 27 | |
| `data/packs/core/python/bytecode_checks.py` | `src/checks/bytecode.ts` | 21 | |
| `data/packs/core/python/consistency_checks.py` | `src/checks/consistency.ts` | 104 | |
| `data/packs/core/python/analyzability_checks.py` | `src/checks/analyzability.ts` | 120 | |
| `data/packs/core/python/external_tool_checks.py` | `src/checks/external-tools.ts` | 322 | |
| `data/packs/core/python/allowed_tools_checks.py` | `src/checks/allowed-tools.ts` | 227 | |

### Library Substitutions

> **Parity constraint:** Every library substitution must produce the same finding tuples `(ruleId, severity, category, filePath, lineNumber)` as the Python version on the shared test fixtures. If a TS library detects fewer OR more cases than the Python equivalent, that's a parity gap that must be documented and resolved. The parity contract requires identical tuple sets — extra findings break parity just as missing findings do.

- Python `magika` (AI file detection) → Use `file-type` npm package for magic byte detection. Covers the common cases (ELF, Mach-O, PE, PDF, Office formats). For edge cases, fall back to extension-based classification from `file-utils.ts`. **Parity risk:** `magika` uses ML for 200+ types; `file-type` uses magic bytes for ~100 types. Run both on the parity fixture set during Stage 5C to identify gaps. If gaps exist, add targeted magic byte checks for the missing types.
- Python `pdfid` (PDF analysis) → Inline byte-pattern scanning with `Buffer.indexOf()`. The Python code scans for `/JavaScript`, `/JS`, `/OpenAction`, `/AA`, `/Launch` markers in PDF byte streams — no actual PDF parsing needed. ~15 lines of code. No dependency required.
- Python `oletools` (Office macros) → No direct TS equivalent. **Parity-preserving approach:** Port the specific checks the Python code performs (VBA macro presence, external links, DDE fields) as targeted byte-pattern scans on Office XML. Do NOT "flag all Office files as suspicious" — that would produce findings the Python version doesn't, breaking parity. Read `static.py` to identify the exact oletools calls and replicate their detection logic.
- Python `confusable-homoglyphs` → Use `confusables` npm package (already installed). Provides `isConfusable()` and `isDangerous()` APIs matching the Python `confusables.is_confusable()` and `confusables.is_dangerous()` calls. If it proves insufficient, vendor the Unicode confusables data table directly.
- Python `zipfile`/`tarfile` → Node built-in `zlib` + `tar` npm package. Add zip bomb detection (check compression ratio). **Parity constraint:** Archive extraction must discover the same files the Python version discovers.

### Skeleton → Tests → Implementation

**Skeleton:** BytecodeAnalyzer, file magic functions, content extractor, remaining check pack functions — all stubs.

**Tests:** Port from `test_file_magic.py` (464), `test_extractors.py` (329), `test_bytecode_analyzer.py` (358), `test_analyzability.py`. Need fixture files with magic byte mismatches, archives, .pyc files.

**Implementation:** File magic is lookup table + header reading. Bytecode analyzer checks .pyc/.py correspondence. Content extractor handles archive unpacking. Check packs are function-per-check, same pattern as Stage 2A.

---

## Stage 2C: Pipeline Analyzer

### What This Stage Delivers
Shell command taint analysis — dangerous pipe chains, fetch+execute patterns, curl|bash detection. Completes the core (no-API-key) analysis layer.

### Module Mapping

| Python Source | TS Target | Lines | Notes |
|---|---|---|---|
| `core/analyzers/pipeline_analyzer.py` | `src/core/analyzers/pipeline.ts` | 798 | |
| `core/command_safety.py` | `src/core/command-safety.ts` | 573 | Command classification |
| `core/static_analysis/bash_taint_tracker.py` | `src/core/analyzers/bash-taint.ts` | 287 | Bash-specific taint |

### Skeleton → Tests → Implementation

**Skeleton:** `PipelineAnalyzer extends BaseAnalyzer` with `analyze(skill)` stub. `CommandSafety` classifier with stubs. `BashTaintTracker` with stubs.

**Tests:** Port from `test_pipeline_analyzer.py` (345), `test_command_safety.py` (395), `test_bash_taint_tracker.py` (247), `test_compound_sequences.py` (446). Tests use inline shell script content — no complex fixtures needed.

**Implementation:** Pipeline analyzer parses shell content for dangerous patterns. Command safety classifies commands (safe/caution/dangerous). Bash taint tracker traces data flow through shell pipes. All regex-based — straight port from Python.

---

## Quality Gate

Same as Phase 1 — full verify chain must pass after each stage's implementation:

```
bun run format:check && bun run lint && bun run typecheck && bun run test
```

Phase 1 tests must remain green throughout Phase 2.
