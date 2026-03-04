# Initial Conversion Implementation

Automated loop infrastructure for porting `skill-scanner` from Python to TypeScript. The Python source at `skill-scanner/skill_scanner/` is a security scanner for AI agent skill packages (~30K lines, 9 analyzers, ~1098 tests). The TypeScript port targets the same behavior with strict parity on detection output.

The port runs in 5 phases, each broken into 3 stages. An orchestrator (Claude Opus) supervises a loop of implementor sessions (Codex) that do the actual coding. The implementor cold-starts every turn — all state lives in log files in this directory.

---

## The 5 Phases

| Phase | Scope | Key Work |
|---|---|---|
| 1. Foundation | Types, loader, policy, rules | Core models, SKILL.md parsing, policy engine, YARA/signature rule system |
| 2. Core Analyzers | Static + pipeline | Manifest/binary/hidden detection, shell taint, pipe chain analysis |
| 3. Advanced Analyzers | Behavioral + trigger | tree-sitter AST parsing, dataflow/taint engine, description analysis |
| 4. LLM + Orchestrator | LLM analyzer + scanner | Vercel AI SDK integration, meta-analyzer, SkillScanner orchestrator |
| 5. CLI + Parity | CLI + validation | citty commands, output formatters, parity testing against Python |

Phase docs with full AC/TC breakdowns, module mappings, and stage details are in `plans/phases/`.

---

## Directory Structure

```
.initial-conversion-impl/
├── run-implementor              # Executable — runs N sequential Codex sessions
├── loop-config.env              # Points to current phase doc, sets model and project root
├── decision-log.md              # Persists across ALL phases — accumulated decisions
├── .turn-counter                # Global turn number, incremented each session
│
├── templates/                   # Static prompt fragments — never modified during the loop
│   ├── implementor-intro.md     # Orientation, environment, working pattern, rules
│   ├── implementor-exit.md      # Log update instructions, verification gate
│   └── orchestrator-seed.md     # First prompt for the orchestrator (read once at start)
│
├── plans/                       # Loop reference material — read-only during execution
│   ├── run-implementor.md       # Script behavior documentation
│   └── phases/                  # One planning doc per phase
│       ├── phase-1-foundation.md
│       ├── phase-2-static-analysis.md
│       ├── phase-3-behavioral-trigger.md
│       ├── phase-4-llm-orchestrator.md
│       └── phase-5-cli-parity.md
│
├── current/                     # Active phase working state — reset at each phase transition
│   ├── progress-log.md          # Steps done/next, notes to self, next turn goal, guardrails
│   ├── questions-log.md         # Implementor asks, orchestrator answers
│   ├── supervisor-log.md        # Orchestrator's review notes for this phase
│   └── sessions/                # Raw Codex session output (one log file per turn)
│
└── completed/                   # Archived when a phase finishes
    ├── phase-1/
    │   ├── progress-log.md
    │   ├── questions-log.md
    │   ├── supervisor-log.md
    │   └── sessions/
    └── ...
```

Additional project locations:
- **Project docs:** `docs/project/` — PRD, EPIC, scaffolding spec, loop design
- **Python source:** `skill-scanner/skill_scanner/`
- **Python tests:** `skill-scanner/tests/`
- **Reference TS patterns:** `../ccs-cloner/`

---

## How It Works

### Actors

**Orchestrator** (Claude Opus) — Keeps context through the current phase. Reads logs directly via file reads. Kicks off implementor batches, reviews progress after each batch, writes guardrails if the implementor is drifting, answers questions, and stops the loop for human input when needed.

**Implementor** (Codex) — Cold-starts every turn with zero memory. Receives an assembled prompt containing the intro, phase doc, progress log, decision log, questions log, and exit instructions. Does the porting work: reads Python source, writes TypeScript, runs tests. Updates logs before ending. Auto-commits after each turn.

### Prompt Assembly

The `run-implementor` script builds the implementor prompt by concatenating in order:

1. `templates/implementor-intro.md` — orientation, environment, working pattern
2. `plans/phases/<current phase>.md` — ACs/TCs, module mappings, stage breakdown
3. `current/progress-log.md` — completed steps, next steps, notes, guardrails
4. `decision-log.md` — accumulated architectural decisions
5. `current/questions-log.md` — open and resolved Q&A
6. `templates/implementor-exit.md` — what to update before session ends

Section markers (`<!-- === PHASE DOC === -->` etc.) separate each piece.

### Turn Lifecycle

1. Script assembles prompt from current state of all files
2. Codex session starts, reads prompt, picks up where last turn left off
3. Implementor works: reads Python, writes TS, runs tests, iterates
4. Before ending: updates progress log, appends decisions, writes questions
5. Session ends, output captured to `current/sessions/NN-<timestamp>.log`
6. Auto-commit: `git add -A && git commit`
7. Script loops to next turn with freshly assembled prompt (picks up log changes)

### Review Cycle

After each batch the orchestrator:
1. Reads `current/progress-log.md` — is work moving forward?
2. Reads `current/questions-log.md` — anything to answer?
3. Reads `decision-log.md` — any new decisions to review?
4. Takes action: continue (kick off next batch), correct (write guardrails, shorter batch), or stop (tell human)
5. Appends review notes to `current/supervisor-log.md`

---

## Starting the Loop

### 1. Start the orchestrator
The orchestrator is a Claude Opus session. Feed it `templates/orchestrator-seed.md` as its first prompt. It contains the full project overview, file locations, authority boundaries, review procedure, and instructions to run a dry-run before the first real batch.

### 2. Orchestrator runs dry-run
```bash
./.initial-conversion-impl/run-implementor --dry-run
```
Writes the assembled prompt to `current/dry-run-prompt-<timestamp>.md` for inspection. Verify the prompt looks correct before proceeding.

### 3. Orchestrator kicks off first batch
```bash
./.initial-conversion-impl/run-implementor
```
Runs 5 implementor turns by default. The orchestrator runs this in the background and gets notified on completion.

### 4. Orchestrator reviews and repeats
Read the logs, take action, kick off next batch. Override turn count when needed:
```bash
./.initial-conversion-impl/run-implementor --turns-override 3
```

---

## Phase Transitions

When the orchestrator determines a phase is complete (all stages done, `bun run verify` passes):

1. Create the archive directory:
   ```bash
   mkdir -p .initial-conversion-impl/completed/phase-N
   ```
2. Archive current phase state:
   ```bash
   mv .initial-conversion-impl/current/progress-log.md .initial-conversion-impl/completed/phase-N/
   mv .initial-conversion-impl/current/questions-log.md .initial-conversion-impl/completed/phase-N/
   mv .initial-conversion-impl/current/supervisor-log.md .initial-conversion-impl/completed/phase-N/
   mv .initial-conversion-impl/current/sessions/ .initial-conversion-impl/completed/phase-N/
   ```
3. Create fresh working state for next phase:
   - `current/progress-log.md` — populated with the new phase's step list from the phase doc
   - `current/questions-log.md` — empty with format headers
   - `current/supervisor-log.md` — empty with format header
   - `mkdir -p .initial-conversion-impl/current/sessions`
4. Update config:
   ```bash
   # Edit .initial-conversion-impl/loop-config.env
   PHASE_DOC="plans/phases/phase-N-name.md"
   ```
5. `decision-log.md` stays in place — it persists across all phases
6. Stop and report to human for review before starting next phase

---

## What the Implementor Reads and Writes

| File | Reads | Writes |
|---|---|---|
| Phase doc (in prompt) | Yes | Never |
| `current/progress-log.md` | Yes | Yes — marks steps done, adds notes, sets next turn goal |
| `decision-log.md` | Yes | Yes — appends new decisions |
| `current/questions-log.md` | Yes | Yes — writes new questions |
| `current/supervisor-log.md` | No | No — orchestrator only |
| Templates (in prompt) | Yes | Never |

---

## Configuration

`loop-config.env`:

| Variable | Current Value | Changed by |
|---|---|---|
| `PHASE_DOC` | `plans/phases/phase-1-foundation.md` | Orchestrator at phase transitions |
| `CODEX_MODEL` | `gpt-5.3-codex` | Human if needed |
| `DEFAULT_TURNS` | `5` | Human if needed |
| `PROJECT_ROOT` | `/Users/leemoore/code/agent-cli-tools/skill-scanner-ts` | Set once |
