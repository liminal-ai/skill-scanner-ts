# Loop Lessons Learned

## Test Parity

**The biggest gap in this run.** 578 of ~919 Python tests not ported (37% coverage). Three causes:

1. **Phase docs underspecified test scope** — said "Port from test_X.py (N lines)" without enumerating test methods. Implementor interpreted as "write enough tests to prove correctness."
2. **Implementor under-delivered** — even generous interpretation of "port from test_llm_analyzer.py (773 lines)" doesn't justify 11 tests. The ratio should have been a red flag at every review.
3. **Nobody enforced it** — orchestrator, both reviewers, and supervisor all saw test count gaps and treated them as P2/nice-to-have instead of requirement violations.

**Fix for future ports:**
- Phase docs list source files with explicit default: "Port full functionality and full tests from these files unless otherwise specified"
- Each file listing includes: source path, line count, test method count
- If partial port is intended, the phase doc must say so explicitly per file
- Verification prompts must include completeness checks: "For each source file listed in the phase doc, confirm all public methods have TS equivalents. For each test file, confirm all test methods have TS equivalents. Report missing items by name."
- Treat test parity as a gate, not a metric — review cannot pass if test count ratio is below threshold without explicit justification

## Implementor Self-Verification Stage

Each implementation turn should end with a self-verification step before logging completion. Standard instructions:
1. Re-read the phase doc's file list for the current stage
2. For each source file listed: confirm all public methods/classes have TS equivalents
3. For each test file listed: count Python test methods, count TS test methods, report the ratio
4. If ratio is below 100%, either port the missing tests or log which ones are missing and why
5. Only mark the stage as complete after self-verification passes

This adds one step to the implementor's turn but catches the "good enough" pruning at the source rather than relying on downstream review.

## Implementor Behavior
- Skeleton → tests → implementation pattern works well
- Drifts across phase boundaries when it finishes early — needs explicit stop guardrail
- Notes to Self section grows unbounded — cap at ~15 lines
- Writes clean TS — Biome rarely flags issues
- Token usage: ~70K skeleton turns, ~110K complex turns

## Orchestrator
- Loses executive function under momentum — blew through Phase 2→3 boundary without stopping
- Needs its own reflection log or checklist before each batch
- Fresh orchestrator per phase works (Phase 3-5 orchestrator was clean after clone)
- **Always get a lessons dump before shutting down an orchestrator** — missed this for Phase 3-5 orchestrator

## Batch Management
- 5-turn batches are the sweet spot
- `--turns-override 3` for first batch of new phase
- Dry-run before first batch catches assembly issues
- Progress log is the implementor's primary memory

## Review Process
- Dual review (senior-engineer + codex-subagent) catches different things — worth the cost
- Verify all reviewer claims in the codebase before acting
- Reviewers identify test gaps but frame them as coverage improvements, not requirement violations
- **Simple math catches gaps** — 773-line test file producing 11 TS tests is an obvious red flag. Do the math.

## Infrastructure
- Phase transition should be scripted
- Phase boundary guardrail works when added to progress log
- Decision log (append-only) prevents re-litigation
- Questions log works for async orchestrator↔implementor communication
- Library substitution research before implementation saves multi-turn blockers

## Opus Bias
- Systematically reduces scope without asking — treats "good enough" as done
- Privileges speed over completeness as a default assumption
- This bias propagates through every actor in the loop (implementor, orchestrator, reviewers, supervisor)
- Counter it with explicit requirements and gates, not implicit expectations
