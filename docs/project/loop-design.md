# Implementor Loop Design

How the automated port loop works. Two actors, shared log files, one CLI tool.

---

## Actors

### Orchestrator (Claude Opus — persistent session per phase)
- Keeps context through the phase, resets between phases
- Reads all logs directly (file reads, not injection)
- Kicks off implementor batches via `run-implementor` CLI tool
- Reviews logs after each batch
- Can rewrite logs to course-correct
- Stops the loop for human input when needed
- Detects phase completion and reports to human (human approves before next phase starts)

### Implementor (Codex — cold-start every turn)
- No persistent memory. All state lives in log files.
- Gets a constructed prompt each turn: standard intro + phase doc + logs + exit instructions
- Does the porting work: reads Python, writes TypeScript, runs tests
- Updates logs before ending each turn
- Auto-commits between turns

---

## Shared Artifacts

All logs live in `.initial-conversion-impl/current/ (phase-scoped) and .initial-conversion-impl/ (project-scoped):`:

### progress-log.md
The implementor's task tracker. What's done, what's next, notes to self.

```markdown
# Progress Log

## Completed
- [x] Stage 1A skeleton: types, enums, error classes (Turn 3)
- [x] Stage 1A tests: ported test_models.py (Turn 4)

## In Progress
- [ ] Stage 1A implementation: fill in model stubs

## Up Next
- [ ] Stage 1B skeleton: SkillLoader, StructuralValidator
- [ ] Stage 1B tests: port test_loader.py, test_strict_structure.py

## Notes to Self
- gray-matter returns `data` as Record<string, unknown>, need to cast to SkillManifest shape
- Severity enum values must be lowercase strings to match Python JSON output

## Next Turn Goal
Finish Stage 1A implementation — all test_models tests passing.

## Guardrails (written by orchestrator — do not modify)
<!-- orchestrator writes course corrections here -->
```

### decision-log.md
Architectural decisions. Append-only (implementor adds, orchestrator can annotate). Stable IDs.

```markdown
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
```

### questions-log.md
Async communication between implementor and orchestrator.

```markdown
# Questions Log

Questions are written by the implementor. Answers are written by the orchestrator.
Orchestrator clears resolved Q&A periodically to keep this file focused.

## Open

### Q-001: @litko/yara-x API for namespace compilation
The Python code uses `compiler.new_namespace(ns)` before adding rules. Does @litko/yara-x support namespaces? I couldn't find it in the README.
> **Status:** Unanswered

## Resolved
<!-- Orchestrator moves answered questions here, then clears old ones -->
```

### supervisor-log.md
The orchestrator's own notes. Updated after each review. Not read by the implementor.

```markdown
# Supervisor Log

## Review 1 (after turns 1-5)
Phase 1 Stage 1A skeleton complete. Tests ported. Implementation in progress.
Trajectory: on track. No corrections needed.
Answered Q-001 about yara-x namespaces.

## Review 2 (after turns 6-10)
...
```

### Session Logs
Raw Codex session output. Stored in `.initial-conversion-impl/current/ (phase-scoped) and .initial-conversion-impl/ (project-scoped):sessions/`:
```
01-<session-id>.log
02-<session-id>.log
...
```
Not routinely read. Audit trail for debugging if something goes wrong.

---

## Turn Lifecycle

### Implementor Turn
1. `run-implementor` assembles prompt from templates + current log files
2. Codex starts with constructed prompt, reads it, orients
3. Works: reads Python source, writes TS, runs tests, iterates
4. Before ending: updates progress-log.md (mark done, add notes, set next turn goal), appends to decision-log.md if decisions were made, writes questions to questions-log.md if blocked
5. Commits all changes (code + log updates)
6. Session ends, output captured to session log file

### Orchestrator Review (after every batch)
1. Reads progress-log.md, decision-log.md, questions-log.md
2. Assesses trajectory: is progress moving forward? any churn?
3. Answers questions in questions-log.md (or escalates to human)
4. If course correction needed: rewrites progress-log.md guardrails section
5. Appends to supervisor-log.md
6. Decides: kick off next batch, or stop for human

---

## Orchestrator Authority

### Can do without asking human
- Answer implementor questions about the codebase, toolchain, or libraries
- Rewrite the progress log guardrails section
- Adjust batch size (--turns-override)
- Clear resolved questions from questions log
- Detect phase completion when all stages pass verification and report to human

### Must stop and ask human
- Architectural decisions not covered by existing decision log entries
- Repeated failure on the same step across 2+ batches
- Questions about product requirements or scope
- Phase transition (human reviews before next phase starts)
- Implementor questions the orchestrator can't confidently answer

---

## Phase Lifecycle

1. **Human** reviews previous phase output (or starts fresh for Phase 1)
2. **Human** tells orchestrator to start Phase N
3. **Orchestrator** initializes logs for the phase (fresh progress-log, carry forward decision-log)
4. **Orchestrator** kicks off first implementor batch
5. **Loop**: orchestrator reviews → kicks off next batch → reviews → ...
6. **Orchestrator** detects phase complete (all stages done, verification passes)
7. **Orchestrator** tells human "Phase N complete, ready for review"
8. **Human** reviews, decides whether to continue or reset orchestrator context

---

## Batch Size Guidance

- **Default: 5 turns** — standard operating cadence
- **3 turns** — after a correction, shorter leash to verify fix took hold
- **7-8 turns** — things going smoothly, stages are large, less review overhead
- **1 turn** — debugging a specific issue, want immediate review after

The orchestrator adjusts based on what he sees in the logs. No automated rules — judgment call each time.
