# Phase 3: Advanced Analyzers — Behavioral + Trigger

Behavioral analysis (tree-sitter + dataflow + taint) and trigger analysis. The hardest engineering in the port — the Python dataflow engine has no off-the-shelf TS equivalent. Depends on Phase 1 foundation + Phase 2 base analyzer pattern.

---

## ACs/TCs from Epic

### From Flow 5: Behavioral Analysis
- **AC-5.1** — Behavioral analyzer detects issues in Python and Bash (TC-5.1a, TC-5.1b)
- **AC-5.2** — Forward dataflow traces sources to sinks (TC-5.2a, TC-5.2b)
- **AC-5.3** — Taint tracking through assignments and calls (TC-5.3a, TC-5.3b)
- **AC-5.5** — Cross-file correlation (TC-5.5a)

> **Traceability note:** AC-5.4 (bash-specific taint) and AC-5.6 (pipeline taint) are owned by Phase 2 Stage 2C (pipeline analyzer). The behavioral analyzer in this phase _reuses_ the bash taint tracker from Phase 2 but does not own those ACs.

### From Flow 6: Trigger Analysis
- **AC-6.1** — Detect overly generic descriptions (TC-6.1a, TC-6.1b, TC-6.1c)
- **AC-6.2** — Detect keyword baiting (TC-6.2a)
- **AC-6.3** — Trigger analyzer is opt-in (TC-6.3a, TC-6.3b)

---

## Stage 3A: tree-sitter + Python Parser

### What This Stage Delivers
tree-sitter integration with Python and Bash grammars. AST parsing of Python source files. Function context extraction, name resolution, basic type analysis. After this stage, the system can parse Python/Bash files into ASTs and extract structural information.

### Module Mapping

| Python Source | TS Target | Lines | Notes |
|---|---|---|---|
| `core/static_analysis/parser/python_parser.py` | `src/analysis/parser/python-parser.ts` | 383 | Replace `ast.parse()` with tree-sitter |
| `core/static_analysis/context_extractor.py` | `src/analysis/context-extractor.ts` | 818 | Function-level context extraction |
| `core/static_analysis/semantic/name_resolver.py` | `src/analysis/semantic/name-resolver.ts` | 206 | Scope/name resolution |
| `core/static_analysis/semantic/type_analyzer.py` | `src/analysis/semantic/type-analyzer.ts` | 200 | Basic type analysis |
| (new) | `src/analysis/parser/tree-sitter-setup.ts` | — | tree-sitter initialization, grammar loading |

### Library Setup
- `web-tree-sitter` (v0.26.6) — WASM-based tree-sitter. Already installed. Works in Bun (confirmed). The native `tree-sitter` npm is abandoned — do NOT use it.
- `tree-sitter-python` — Ships `tree-sitter-python.wasm` file. Already installed.
- `tree-sitter-bash` — Ships `tree-sitter-bash.wasm` file. Already installed.

**Initialization pattern** (async, must happen once at startup):
```typescript
import { Parser, Language } from "web-tree-sitter";

await Parser.init();
const parser = new Parser();
const pythonLang = await Language.load(
  "node_modules/tree-sitter-python/tree-sitter-python.wasm"
);
parser.setLanguage(pythonLang);
const tree = parser.parse(sourceCode);
// IMPORTANT: call tree.delete() and parser.delete() when done (manual WASM memory cleanup)
```

**Key differences from native tree-sitter:** Async init (`await Parser.init()`), async grammar loading (`Language.load()`), manual memory management (`tree.delete()`, `parser.delete()`). Parsing and query APIs are identical to native.

### AST Mapping: Python ast → tree-sitter

The Python code uses `ast.parse()` which produces `ast.FunctionDef`, `ast.Call`, `ast.Name`, `ast.Import`, etc. tree-sitter-python produces a CST with named nodes. Key mappings:

| Python ast node | tree-sitter-python node type |
|---|---|
| `ast.FunctionDef` | `function_definition` |
| `ast.AsyncFunctionDef` | `function_definition` (with `async` keyword child) |
| `ast.Call` | `call` |
| `ast.Name` | `identifier` |
| `ast.Import` | `import_statement` |
| `ast.ImportFrom` | `import_from_statement` |
| `ast.Assign` | `assignment` |
| `ast.Return` | `return_statement` |
| `ast.If` | `if_statement` |
| `ast.For` | `for_statement` |
| `ast.While` | `while_statement` |
| `ast.Try` | `try_statement` |
| `ast.With` | `with_statement` |
| `ast.Attribute` | `attribute` |
| `ast.Subscript` | `subscript` |

Use `node.namedChildren` (not `node.children`) for AST-like traversal. tree-sitter includes whitespace/punctuation in `children` but not in `namedChildren`.

### tree-sitter Query Patterns

tree-sitter's S-expression query language can replace some of the manual AST walking:

```scheme
;; Find all function calls
(call function: (identifier) @fn-name)

;; Find subprocess.run() style calls
(call function: (attribute object: (identifier) @mod attribute: (identifier) @fn))

;; Find imports
(import_from_statement module_name: (dotted_name) @module)
```

### Skeleton → Tests → Implementation

**Skeleton:** `TreeSitterSetup` (singleton parser initialization), `PythonParser` class with `parse(content) → AST`, `ContextExtractor` with `extractFunctions(ast)`, `NameResolver` with `resolve(ast)`, `TypeAnalyzer` with `analyze(ast)` — all stubs.

**Tests:** Port parsing-related tests from `behavioral/test_behavioral_analyzer.py`. Create targeted tests: parse a Python file, verify function definitions are extracted, verify imports are found, verify call sites are identified.

**Implementation:** Build the parser layer bottom-up. tree-sitter setup → parse content → walk AST to extract functions → resolve names within scopes → basic type inference. The context extractor is the most complex — 818 lines of Python that extracts function-level "what does this function do" context.

---

## Stage 3B: Dataflow + Taint Engine

### What This Stage Delivers
Forward dataflow analysis, taint tracking, control flow graph construction, cross-function and cross-file analysis. The core security analysis engine.

### Module Mapping

| Python Source | TS Target | Lines | Notes |
|---|---|---|---|
| `core/static_analysis/taint/tracker.py` | `src/analysis/taint/tracker.ts` | 252 | Taint label propagation |
| `core/static_analysis/dataflow/forward_analysis.py` | `src/analysis/dataflow/forward-analysis.ts` | 717 | Main dataflow engine |
| `core/static_analysis/cfg/builder.py` | `src/analysis/cfg/builder.ts` | 439 | Control flow graph |
| `core/static_analysis/interprocedural/call_graph_analyzer.py` | `src/analysis/interprocedural/call-graph.ts` | 408 | Cross-function analysis |
| `core/static_analysis/interprocedural/cross_file_analyzer.py` | `src/analysis/interprocedural/cross-file.ts` | 190 | Cross-file patterns |

### Port Strategy

This is the hardest engineering work. The Python code uses its own `ast` module output as input to the dataflow engine. We've replaced the parser with tree-sitter in Stage 3A, so the dataflow engine's input format changes. Strategy:

1. **Define an intermediate representation** that both the tree-sitter parser output and the dataflow engine understand. The Python code implicitly uses `ast` node types as this IR. In TS, define explicit types: `FunctionContext`, `CallSite`, `DataFlowNode`, `TaintLabel`, etc.
2. **Port the taint tracker first** — it's the simplest (252 lines) and defines the taint label types the rest depends on.
3. **Port the CFG builder** — it constructs control flow from AST, needed by forward analysis.
4. **Port forward analysis** — the main dataflow engine (717 lines). Sources → propagation → sinks.
5. **Port interprocedural** — cross-function and cross-file last, as they layer on top.

### Sources and Sinks (from Python code)

The Python defines sources (where tainted data enters) and sinks (where it's dangerous). Read `forward_analysis.py` for the full lists. Key examples:

**Sources:** `os.environ`, `input()`, `sys.argv`, file reads, network responses
**Sinks:** `subprocess.run()`, `os.system()`, `exec()`, `eval()`, network sends, file writes

### Skeleton → Tests → Implementation

**Skeleton:** All classes/functions with type signatures, throwing `NotImplementedError`. Define the IR types.

**Tests:** Port from `behavioral/test_enhanced_behavioral.py` (226 lines). Create targeted dataflow tests: "given this Python code, the taint engine should flag variable X reaching sink Y."

**Implementation:** Follow the port strategy above — taint tracker → CFG → forward analysis → interprocedural. Each module is independently testable once its input types exist.

---

## Stage 3C: Behavioral + Trigger Analyzers

### What This Stage Delivers
The behavioral analyzer that orchestrates the Stage 3A/3B subsystems, and the trigger analyzer for description quality. After this stage, all non-LLM analyzers are functional.

### Module Mapping

| Python Source | TS Target | Lines | Notes |
|---|---|---|---|
| `core/analyzers/behavioral_analyzer.py` | `src/core/analyzers/behavioral.ts` | 663 | Orchestrates the analysis subsystem |
| `core/analyzers/trigger_analyzer.py` | `src/core/analyzers/trigger.ts` | 341 | Description quality analysis |
| `data/packs/core/python/trigger_checks.py` | `src/checks/trigger.ts` | 261 | Trigger check functions |

### Skeleton → Tests → Implementation

**Skeleton:** `BehavioralAnalyzer extends BaseAnalyzer` with `analyze(skill)` stub. `TriggerAnalyzer extends BaseAnalyzer` with `analyze(skill)` stub. Trigger check functions.

**Tests:** Port from `behavioral/test_behavioral_analyzer.py` (451 lines — the full file, beyond what was used in 3A). Trigger tests are self-contained — test skills with generic/stuffed descriptions.

**Implementation:** Behavioral analyzer wires together parser → context extraction → dataflow → taint → cross-file into the `analyze()` method. Trigger analyzer is simpler — regex and word frequency analysis on SKILL.md descriptions.

---

## Quality Gate

```
bun run format:check && bun run lint && bun run typecheck && bun run test
```

Phase 1 + Phase 2 tests must remain green throughout Phase 3.
